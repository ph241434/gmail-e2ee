import {
  assertKeyMatchesEmail,
  CONTACT_MAX_KEY_CHANGES,
  ContactError,
  getPreviouslyVerifiedKeys,
  inspectContactKey,
  isVerifiedContactKey,
  normalizeContactDetails,
  normalizeEmail,
  normalizeContactKey,
  parseContact,
  validateContactKeyMaterial,
  withRevocations,
  type Contact,
  type ContactTrustStatus
} from "../contacts/contact";
import { planContactRestore, type ContactBackup, type ContactRestorePlan } from "../contacts/contactBackup";
import { describeUnusableKey, mergePublicKeys, readRevocation, type ParsedPublicKey, type Revocation } from "../pgp/keys";

// Version 2 contacts hold OpenPGP keys; the RSA prototype's "gmail-e2ee-contacts" database is left untouched.
export const CONTACT_DATABASE_NAME = "gmail-e2ee-openpgp-contacts";
const STORE_NAME = "contacts";
/** Fingerprints of keys whose owners revoked them. Kept apart from contacts, whose history is limited and which can be deleted. */
const REVOKED_STORE_NAME = "revoked-keys";
/** Which exact messages were verified while their signer's key was still current. Holds no text. */
const MESSAGE_STORE_NAME = "verified-messages";
const DATABASE_VERSION = 3;
/** How long an upgrade waits for another tab to finish with the database. That normally takes milliseconds. */
const UPGRADE_WAIT_MS = 3_000;

/**
 * One message that was verified while the key that signed it was current. It is tied to the
 * decision behind that: a contact's key is verified at one moment, and withdrawing that,
 * changing the address, or verifying again later each make it a different decision.
 */
export interface VerifiedMessage {
  /** From getMessageDigest: identifies the encrypted bytes, not the text. */
  digest: string;
  /** Fingerprint of the user's own key at that time, so a record serves only the identity that made it. */
  reader: string;
  signerFingerprint: string;
  /** Empty for a message the user signed. */
  contactId: string;
  /** When the user verified the contact's key. Empty for a message the user signed. */
  verifiedAt: string;
}

/** What is saved at one moment, read in one step, for checking that nothing changed since. */
export interface ContactSnapshot {
  /** Revision of every contact, by ID. Every change to a contact raises it. */
  revisions: ReadonlyMap<string, number>;
  revoked: ReadonlySet<string>;
}

export class ContactConflictError extends ContactError {
  constructor() {
    super("This contact changed in another tab. Select it again before continuing.");
    this.name = "ContactConflictError";
  }
}

/** A plan for restoring contacts, tied to what was saved when it was made. */
export interface PreparedRestore {
  plan: ContactRestorePlan;
  basis: string;
}

/** A saved record that fails its checks. Nothing in it is trusted; the label only helps the user recognise it. */
export interface DamagedContact {
  id: string;
  label: string;
}

function withoutVerification(status: ContactTrustStatus): ContactTrustStatus {
  return status === "changed" || status === "revoked" ? status : "unverified";
}

async function readContact(record: unknown, revoked: ReadonlySet<string>): Promise<Contact> {
  return validateContactKeyMaterial(withRevocations(parseContact(record), revoked));
}

/** Separates the records that pass their checks from those that do not. */
async function sortReadable(records: unknown[], revoked: ReadonlySet<string>): Promise<{ contacts: Contact[]; damaged: unknown[] }> {
  const contacts: Contact[] = [];
  const damaged: unknown[] = [];
  await Promise.all(records.map(async (record) => {
    try {
      contacts.push(await readContact(record, revoked));
    } catch {
      damaged.push(record);
    }
  }));
  contacts.sort((left, right) => left.name.localeCompare(right.name) || left.email.localeCompare(right.email));
  return { contacts, damaged };
}

/** Both stores return their records in key order, so equal content always gives equal text. */
function describeBasis(records: unknown[], revoked: IDBValidKey[]): string {
  return JSON.stringify([records, revoked]);
}

export class ContactStore {
  /** `onChanged` runs after each successful write: a new, edited, verified, unverified or deleted contact. */
  constructor(private readonly factory: IDBFactory = indexedDB, private readonly onChanged?: () => void) {}

  async list(): Promise<Contact[]> {
    const { result, revoked } = await this.read((store) => store.getAll());
    const contacts = await Promise.all(result.map((record: unknown) => readContact(record, revoked)));
    return contacts.sort((left, right) => left.name.localeCompare(right.name) || left.email.localeCompare(right.email));
  }

  /**
   * Every contact that passes its checks, with the ones that do not set apart. A damaged
   * record vouches for nobody and is never encrypted to, but it must not stop the user
   * reading mail from everyone else.
   */
  async listReadable(): Promise<{ contacts: Contact[]; damaged: DamagedContact[] }> {
    const { result, revoked } = await this.read<unknown[]>((store) => store.getAll());
    const { contacts, damaged } = await sortReadable(result, revoked);
    return {
      contacts,
      damaged: damaged.map((record) => {
        const { id, email } = record as { id: string; email?: unknown };
        return { id, label: typeof email === "string" && email ? email.slice(0, 254) : "unknown address" };
      })
    };
  }

  /** Everything a backup keeps about contacts, read in one step, and how many damaged records it leaves out. */
  async exportBackup(): Promise<ContactBackup & { damaged: number }> {
    const { contacts, damaged, revoked } = await this.readSaved();
    return { contacts, revoked, damaged: damaged.length };
  }

  /** Works out what restoring would change. Saves nothing. */
  async prepareRestore(backup: ContactBackup): Promise<PreparedRestore> {
    const { basis, ...saved } = await this.readSaved();
    return { basis, plan: await planContactRestore(backup, saved, new Date().toISOString()) };
  }

  /**
   * Saves a prepared restore as a whole or not at all. Refuses if anything saved here has
   * changed since it was prepared, so it can neither overwrite a newer decision nor add
   * something the user was not asked about.
   */
  async restore({ plan, basis }: PreparedRestore): Promise<void> {
    const database = await this.open();
    try {
      await new Promise<void>((resolve, reject) => {
        const transaction = database.transaction([STORE_NAME, REVOKED_STORE_NAME], "readwrite");
        const store = transaction.objectStore(STORE_NAME);
        const revokedStore = transaction.objectStore(REVOKED_STORE_NAME);
        let failure: Error | undefined;
        const records = store.getAll();
        const revoked = revokedStore.getAllKeys();
        // Requests in one transaction finish in order, so the contacts have been read by now.
        revoked.onsuccess = () => {
          try {
            if (describeBasis(records.result, revoked.result) !== basis) {
              throw new ContactError("Saved contacts changed in another window meanwhile.");
            }
            for (const contact of [...plan.withdrawn, ...plan.added]) store.put(parseContact(contact));
            const known = new Set(revoked.result);
            for (const fingerprint of plan.revoked) {
              if (!known.has(fingerprint)) revokedStore.put({ recordedAt: new Date().toISOString() }, fingerprint);
            }
          } catch (error) {
            failure = error instanceof Error ? error : undefined;
            transaction.abort();
          }
        };
        transaction.oncomplete = () => resolve();
        transaction.onabort = () => reject(failure ?? new ContactError("Unable to save the contacts."));
      });
    } finally {
      database.close();
    }
    this.onChanged?.();
  }

  private async readSaved() {
    const { result: records, revoked } = await this.read<unknown[]>((store) => store.getAll());
    const { contacts, damaged } = await sortReadable(records, revoked);
    return {
      contacts, revoked: [...revoked], basis: describeBasis(records, [...revoked]),
      damaged: damaged.map((record) => {
        const { id, email, key } = record as { id: string; email?: unknown; key?: { fingerprint?: unknown } | null };
        return { id, email, fingerprint: key?.fingerprint };
      })
    };
  }

  /** Deletes a record that fails its checks. Refuses if the record turns out to be readable. */
  async deleteDamaged(id: string): Promise<void> {
    const { damaged } = await this.listReadable();
    if (!damaged.some((record) => record.id === id)) throw new ContactConflictError();
    await this.write(id, "damaged", () => undefined);
  }

  async get(id: string): Promise<Contact> {
    const { result, revoked } = await this.read<unknown>((store) => store.get(id));
    if (result === undefined) throw new ContactError("This contact no longer exists. Select another contact.");
    return readContact(result, revoked);
  }

  /** Looks a contact up by address. Returns undefined when nobody is saved under it. */
  async findByEmail(email: string): Promise<Contact | undefined> {
    const { result, revoked } = await this.read<unknown>((store) => store.index("email").get(normalizeEmail(email)));
    return result === undefined ? undefined : readContact(result, revoked);
  }

  /** True if the key's owner revoked it, whichever contact or card that was learned through. */
  async isRevoked(fingerprint: string): Promise<boolean> {
    return (await this.read((store) => store.count())).revoked.has(fingerprint);
  }

  async snapshot(): Promise<ContactSnapshot> {
    const { result, revoked } = await this.read<{ id: string; revision: number }[]>((store) => store.getAll());
    return { revisions: new Map(result.map(({ id, revision }) => [id, revision])), revoked };
  }

  /** Records a revoked key even if no contact uses it, so an older copy of it is refused later. */
  async learnRevocation(armoredKey: string): Promise<boolean> {
    const revocation = await readRevocation(armoredKey);
    if (revocation) await this.saveRevokedFingerprint(revocation.fingerprint);
    return revocation !== undefined;
  }

  private async saveRevokedFingerprint(fingerprint: string): Promise<void> {
    if (!await this.isRevoked(fingerprint)) await this.write(undefined, null, () => undefined, fingerprint);
  }

  async create(name: string, email: string, armoredKey: string): Promise<Contact> {
    const details = normalizeContactDetails(name, email);
    await this.learnRevocation(armoredKey);
    const key = await normalizeContactKey(armoredKey);
    if (await this.isRevoked(key.fingerprint)) throw new ContactError(describeUnusableKey("revoked"));
    assertKeyMatchesEmail(key, details.email);
    const now = new Date().toISOString();
    const contact: Contact = {
      version: 2, id: crypto.randomUUID(), ...details, revision: 1,
      createdAt: now, updatedAt: now,
      key: {
        publicKeyArmored: key.armoredKey, fingerprint: key.fingerprint,
        status: "unverified", firstSeenAt: now, verifiedAt: null, changes: []
      }
    };
    await this.write(contact.id, null, () => contact);
    return contact;
  }

  async updateKey(id: string, revision: number, armoredKey: string): Promise<Contact> {
    const contact = await this.current(id, revision);
    const previous = contact.key;
    const now = new Date().toISOString();
    // Looked for first: a revocation need not hold a key that could be used or named.
    const revocation = await readRevocation(armoredKey, [
      previous.publicKeyArmored, ...previous.changes.map((change) => change.previousPublicKeyArmored)
    ]);
    if (revocation) return this.saveRevocation(contact, revocation, now);
    let normalized = await inspectContactKey(armoredKey);
    if (previous.fingerprint === normalized.fingerprint) {
      return this.updateSameKey(contact, normalized, now);
    }
    // For a key this contact used before, count what was already known about it, so an older
    // copy cannot bring back a key or an address its owner has withdrawn.
    const known = previous.changes.filter((change) => change.previousFingerprint === normalized.fingerprint);
    const revoked = await this.isRevoked(normalized.fingerprint);
    let changes = previous.changes;
    for (const change of known) {
      const saved = await inspectContactKey(change.previousPublicKeyArmored);
      normalized = await mergePublicKeys(saved, normalized);
      const owner = change.previousEmail ?? contact.email;
      if (revoked || normalized.validity === "revoked" || (saved.emails.includes(owner) && !normalized.emails.includes(owner))) {
        // The owner withdrew a key this contact has already moved on from: it stops vouching for older mail.
        changes = changes.map((entry) => entry === change
          ? { ...entry, previousPublicKeyArmored: normalized.armoredKey, previousVerifiedAt: null } : entry);
      }
    }
    if (known.length && (revoked || normalized.validity === "revoked" ||
        (changes !== previous.changes && !normalized.emails.includes(contact.email)))) {
      const updated: Contact = { ...contact, revision: revision + 1, updatedAt: now, key: { ...previous, changes } };
      await this.write(id, revision, () => updated);
      return updated;
    }
    if (revoked) throw new ContactError(describeUnusableKey("revoked"));
    if (normalized.validity !== "valid") throw new ContactError(describeUnusableKey(normalized.validity));
    assertKeyMatchesEmail(normalized, contact.email);
    const updated: Contact = {
      ...contact, revision: revision + 1, updatedAt: now,
      key: {
        publicKeyArmored: normalized.armoredKey, fingerprint: normalized.fingerprint,
        status: "changed", firstSeenAt: now, verifiedAt: null,
        // Keep the replaced key itself, so mail it signed can still be checked later.
        changes: [...changes, {
          previousFingerprint: previous.fingerprint, previousPublicKeyArmored: previous.publicKeyArmored,
          previousName: contact.name, previousEmail: contact.email,
          fingerprint: normalized.fingerprint, changedAt: now, previousVerifiedAt: previous.verifiedAt
        }].slice(-CONTACT_MAX_KEY_CHANGES)
      }
    };
    await this.write(id, revision, () => updated);
    return updated;
  }

  /** Saves an owner's revocation: for this contact's current key, one it used before, or, failing both, the key alone. */
  private async saveRevocation(contact: Contact, { fingerprint, updatedKey }: Revocation, now: string): Promise<Contact> {
    if (!updatedKey) {
      await this.saveRevokedFingerprint(fingerprint);
      throw new ContactError(describeUnusableKey("revoked"));
    }
    const { key } = contact;
    const updated: Contact = {
      ...contact, revision: contact.revision + 1, updatedAt: now,
      key: {
        ...key,
        ...(key.fingerprint === fingerprint
          ? { publicKeyArmored: updatedKey, status: "revoked" as const, verifiedAt: null } : {}),
        changes: key.changes.map((change) => change.previousFingerprint === fingerprint
          ? { ...change, previousPublicKeyArmored: updatedKey, previousVerifiedAt: null } : change)
      }
    };
    await this.write(contact.id, contact.revision, () => updated, fingerprint);
    return updated;
  }

  /**
   * Takes in a newer copy of the key already saved. The decision is kept, but the owner's
   * added subkeys, addresses, expiry changes and withdrawals are merged in. Merging also
   * means an older copy cannot undo a withdrawal that was already recorded.
   */
  private async updateSameKey(contact: Contact, incoming: ParsedPublicKey, now: string): Promise<Contact> {
    const merged = await mergePublicKeys(await inspectContactKey(contact.key.publicKeyArmored), incoming);
    // The saved copy had this address, so if the merged one does not, its owner withdrew it.
    const withdrawn = contact.key.status === "revoked" || merged.validity === "revoked" || !merged.emails.includes(contact.email);
    const updated: Contact = {
      ...contact, revision: contact.revision + 1, updatedAt: now,
      key: {
        ...contact.key, publicKeyArmored: merged.armoredKey,
        ...(withdrawn ? { status: "revoked" as const, verifiedAt: null } : {})
      }
    };
    await this.write(contact.id, contact.revision, () => updated);
    return updated;
  }

  async setVerified(id: string, revision: number, fingerprint: string, verified: boolean): Promise<Contact> {
    const contact = await this.current(id, revision);
    const key = contact.key;
    if (key.fingerprint !== fingerprint) {
      throw new ContactError("The contact key changed. Compare its current fingerprint before verification.");
    }
    if (verified) {
      if (key.status === "revoked") throw new ContactError("The owner revoked this key, or withdrew this address from it. Ask for their new public key.");
      const { validity } = await inspectContactKey(key.publicKeyArmored);
      if (validity !== "valid") throw new ContactError(describeUnusableKey(validity));
    }
    const now = new Date().toISOString();
    const updated: Contact = {
      ...contact, revision: revision + 1, updatedAt: now,
      key: {
        ...key, status: verified ? "verified" : withoutVerification(key.status),
        verifiedAt: verified ? now : null
      }
    };
    await this.write(id, revision, () => updated);
    return updated;
  }

  async updateDetails(id: string, revision: number, name: string, email: string): Promise<Contact> {
    const contact = await this.current(id, revision);
    const details = normalizeContactDetails(name, email);
    let key = contact.key;
    if (details.email !== contact.email) {
      const parsed = await inspectContactKey(key.publicKeyArmored);
      assertKeyMatchesEmail(parsed, details.email);
      // A key withdrawn only from the earlier address can still be compared and verified for this one.
      const addressOnly = key.status === "revoked" && parsed.validity !== "revoked" && !await this.isRevoked(key.fingerprint);
      key = { ...key, status: addressOnly ? "unverified" : withoutVerification(key.status), verifiedAt: null };
    }
    const updated: Contact = { ...contact, ...details, key, updatedAt: new Date().toISOString(), revision: revision + 1 };
    await this.write(id, revision, () => updated);
    return updated;
  }

  async delete(id: string, revision: number): Promise<void> {
    await this.current(id, revision);
    await this.write(id, revision, () => undefined);
  }

  /**
   * Records that a message was verified. Refuses, by returning false, unless the signer's key
   * is still the contact's current, verified key at the moment of writing: a record made after
   * the key was replaced would be worthless. Does not count as a change to the contacts.
   */
  async rememberVerifiedMessage(message: VerifiedMessage): Promise<boolean> {
    return this.withMessage("readwrite", message, (messages, contact, revoked) => {
      const { digest, reader, signerFingerprint, contactId, verifiedAt } = message;
      const current = contactId
        ? !!contact && isVerifiedContactKey(contact, signerFingerprint) && contact.key.verifiedAt === verifiedAt
        : reader === signerFingerprint && verifiedAt === "";
      if (revoked || !current) return undefined;
      return messages.put({ digest, reader, signerFingerprint, contactId, verifiedAt });
    }).then((written) => written !== undefined);
  }

  /**
   * True if this exact message was recorded, and the decision it was recorded under still stands
   * or stood until the key was replaced. A key since revoked, withdrawn or forgotten vouches for nothing.
   */
  async isVerifiedMessage(message: VerifiedMessage): Promise<boolean> {
    const { digest, reader, signerFingerprint, contactId, verifiedAt } = message;
    const record = await this.withMessage("readonly", message, (messages, contact, revoked) => {
      const stands = contactId
        ? !!contact && ((isVerifiedContactKey(contact, signerFingerprint) && contact.key.verifiedAt === verifiedAt) ||
          getPreviouslyVerifiedKeys(contact).some((change) =>
            change.previousFingerprint === signerFingerprint && change.previousVerifiedAt === verifiedAt))
        : verifiedAt === "";
      return revoked || !stands ? undefined : messages.get([digest, reader, signerFingerprint, contactId]);
    }) as Partial<VerifiedMessage> | undefined;
    return record?.digest === digest && record.reader === reader && record.signerFingerprint === signerFingerprint &&
      record.contactId === contactId && record.verifiedAt === verifiedAt;
  }

  /** Runs `use` with the message's contact and revocation state as saved in the same transaction. */
  private async withMessage(
    mode: IDBTransactionMode,
    { signerFingerprint, contactId }: VerifiedMessage,
    use: (messages: IDBObjectStore, contact: Contact | undefined, revoked: boolean) => IDBRequest | undefined
  ): Promise<unknown> {
    const database = await this.open();
    try {
      return await new Promise((resolve, reject) => {
        const transaction = database.transaction([STORE_NAME, REVOKED_STORE_NAME, MESSAGE_STORE_NAME], mode);
        const contact = transaction.objectStore(STORE_NAME).get(contactId);
        const revoked = transaction.objectStore(REVOKED_STORE_NAME).count(signerFingerprint);
        let request: IDBRequest | undefined;
        // Requests in one transaction finish in order, so the contact has been read by now.
        revoked.onsuccess = () => {
          try {
            const saved = contact.result === undefined ? undefined : parseContact(contact.result);
            request = use(transaction.objectStore(MESSAGE_STORE_NAME), saved, revoked.result > 0);
          } catch {
            transaction.abort();
          }
        };
        transaction.oncomplete = () => resolve(request?.result);
        transaction.onerror = () => reject(new ContactError("Unable to use the record of verified messages."));
        transaction.onabort = () => reject(new ContactError("Unable to use the record of verified messages."));
      });
    } finally {
      database.close();
    }
  }

  private async current(id: string, revision: number): Promise<Contact> {
    const current = await this.get(id);
    if (current.revision !== revision) throw new ContactConflictError();
    return current;
  }

  /** Reads contacts together with the revoked fingerprints, in one step, so neither can be newer than the other. */
  private async read<T>(requestFor: (store: IDBObjectStore) => IDBRequest<T>): Promise<{ result: T; revoked: Set<string> }> {
    const database = await this.open();
    try {
      return await new Promise((resolve, reject) => {
        const transaction = database.transaction([STORE_NAME, REVOKED_STORE_NAME], "readonly");
        const request = requestFor(transaction.objectStore(STORE_NAME));
        const revoked = transaction.objectStore(REVOKED_STORE_NAME).getAllKeys();
        transaction.oncomplete = () => resolve({ result: request.result, revoked: new Set(revoked.result as string[]) });
        transaction.onerror = () => reject(new ContactError("Unable to read saved contacts."));
        transaction.onabort = () => reject(new ContactError("Contact read was interrupted."));
      });
    } finally {
      database.close();
    }
  }

  /**
   * `revision` is the one being replaced, null for a new contact, or "damaged" to skip checks
   * the record cannot pass. `revoked` is a key fingerprint to record as revoked in the same
   * step; without an `id`, that is all that is written.
   */
  private async write(
    id: string | undefined,
    revision: number | null | "damaged",
    next: () => Contact | undefined,
    revoked?: string
  ): Promise<void> {
    const database = await this.open();
    try {
      await new Promise<void>((resolve, reject) => {
        const transaction = database.transaction([STORE_NAME, REVOKED_STORE_NAME, MESSAGE_STORE_NAME], "readwrite");
        const store = transaction.objectStore(STORE_NAME);
        let failure: Error | undefined;
        if (revoked) transaction.objectStore(REVOKED_STORE_NAME).put({ recordedAt: new Date().toISOString() }, revoked);
        const request = id === undefined ? undefined : store.get(id);
        if (request) request.onsuccess = () => {
          try {
            if (revision !== "damaged") {
              const current = request.result === undefined ? undefined : parseContact(request.result);
              if (revision === null ? current !== undefined : current?.revision !== revision) throw new ContactConflictError();
            }
            const updated = next();
            if (updated) store.put(parseContact(updated));
            else {
              store.delete(id!);
              // The records of their messages are part of what deleting a contact removes.
              const messages = transaction.objectStore(MESSAGE_STORE_NAME);
              const theirs = messages.index("contactId").getAllKeys(id!);
              theirs.onsuccess = () => theirs.result.forEach((key) => messages.delete(key));
            }
          } catch (error) {
            failure = error instanceof Error ? error : new ContactError("Unable to update contact.");
            transaction.abort();
          }
        };
        transaction.oncomplete = () => resolve();
        transaction.onerror = (event) => {
          const error = (event.target as IDBRequest).error ?? transaction.error;
          failure ??= error?.name === "ConstraintError"
            ? new ContactError("Another contact already uses this email or public key. Select that contact instead.")
            : new ContactError("Unable to save the contact.");
        };
        transaction.onabort = () => reject(failure ?? new ContactError("Contact update was interrupted."));
      });
    } finally {
      database.close();
    }
    this.onChanged?.();
  }

  private async open(): Promise<IDBDatabase> {
    try {
      return await new Promise<IDBDatabase>((resolve, reject) => {
        const request = this.factory.open(CONTACT_DATABASE_NAME, DATABASE_VERSION);
        let waiting: ReturnType<typeof setTimeout> | undefined;
        let givenUp = false;
        request.onupgradeneeded = ({ oldVersion }) => {
          request.result.createObjectStore(MESSAGE_STORE_NAME, {
            keyPath: ["digest", "reader", "signerFingerprint", "contactId"]
          }).createIndex("contactId", "contactId");
          if (oldVersion >= 2) return;
          const revokedKeys = request.result.createObjectStore(REVOKED_STORE_NAME);
          if (oldVersion < 1) {
            const store = request.result.createObjectStore(STORE_NAME, { keyPath: "id" });
            store.createIndex("email", "email", { unique: true });
            // One key belongs to one contact; reusing it under another address is almost certainly a mistake.
            store.createIndex("fingerprint", "key.fingerprint", { unique: true });
            return;
          }
          // Version 1 recorded a revocation only on the contact it was imported for.
          const contacts = request.transaction!.objectStore(STORE_NAME).getAll();
          contacts.onsuccess = () => {
            for (const { key } of contacts.result as Partial<Contact>[]) {
              if (key?.status === "revoked" && typeof key.fingerprint === "string") {
                revokedKeys.put({ recordedAt: new Date().toISOString() }, key.fingerprint);
              }
            }
          };
        };
        // Another tab is in the middle of something. The upgrade goes ahead by itself once it is done.
        request.onblocked = () => {
          waiting = setTimeout(() => {
            givenUp = true;
            reject(new ContactError("Another Gmail E2EE tab is keeping the saved contacts from being updated. Close or reload that tab, then try again."));
          }, UPGRADE_WAIT_MS);
        };
        request.onsuccess = () => {
          clearTimeout(waiting);
          if (givenUp) request.result.close();
          else resolve(request.result);
        };
        request.onerror = () => {
          clearTimeout(waiting);
          reject(request.error);
        };
      });
    } catch (error) {
      if (error instanceof ContactError) throw error;
      // A tab left open across an update still runs the old code, which cannot read the newer database.
      if ((error as DOMException | null)?.name === "VersionError") {
        throw new ContactError("Your contacts were saved by a newer version of Gmail E2EE than this page is running. " +
          "They are safe. Reload this page. If that does not help, update Gmail E2EE.");
      }
      throw new ContactError("Unable to open local contact storage.");
    }
  }
}
