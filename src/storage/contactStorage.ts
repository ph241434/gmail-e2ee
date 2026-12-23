import {
  assertKeyMatchesEmail,
  CONTACT_MAX_KEY_CHANGES,
  ContactError,
  inspectContactKey,
  normalizeContactDetails,
  normalizeEmail,
  normalizeContactKey,
  parseContact,
  validateContactKeyMaterial,
  type Contact,
  type ContactTrustStatus
} from "../contacts/contact";
import { describeUnusableKey, mergePublicKeys, type ParsedPublicKey } from "../pgp/keys";

// Version 2 contacts hold OpenPGP keys; the RSA prototype's "gmail-e2ee-contacts" database is left untouched.
export const CONTACT_DATABASE_NAME = "gmail-e2ee-openpgp-contacts";
const STORE_NAME = "contacts";

export class ContactConflictError extends ContactError {
  constructor() {
    super("This contact changed in another tab. Select it again before continuing.");
    this.name = "ContactConflictError";
  }
}

/** A saved record that fails its checks. Nothing in it is trusted; the label only helps the user recognise it. */
export interface DamagedContact {
  id: string;
  label: string;
}

function withoutVerification(status: ContactTrustStatus): ContactTrustStatus {
  return status === "changed" || status === "revoked" ? status : "unverified";
}

export class ContactStore {
  /** `onChanged` runs after each successful write: a new, edited, verified, unverified or deleted contact. */
  constructor(private readonly factory: IDBFactory = indexedDB, private readonly onChanged?: () => void) {}

  async list(): Promise<Contact[]> {
    const records = await this.read((store) => store.getAll());
    const contacts = await Promise.all(records.map((record: unknown) => validateContactKeyMaterial(parseContact(record))));
    return contacts.sort((left, right) => left.name.localeCompare(right.name) || left.email.localeCompare(right.email));
  }

  /**
   * Every contact that passes its checks, with the ones that do not set apart. A damaged
   * record vouches for nobody and is never encrypted to, but it must not stop the user
   * reading mail from everyone else.
   */
  async listReadable(): Promise<{ contacts: Contact[]; damaged: DamagedContact[] }> {
    const records: unknown[] = await this.read((store) => store.getAll());
    const contacts: Contact[] = [];
    const damaged: DamagedContact[] = [];
    await Promise.all(records.map(async (record) => {
      try {
        contacts.push(await validateContactKeyMaterial(parseContact(record)));
      } catch {
        const { id, email } = record as { id: string; email?: unknown };
        damaged.push({ id, label: typeof email === "string" && email ? email.slice(0, 254) : "unknown address" });
      }
    }));
    contacts.sort((left, right) => left.name.localeCompare(right.name) || left.email.localeCompare(right.email));
    return { contacts, damaged };
  }

  /** Deletes a record that fails its checks. Refuses if the record turns out to be readable. */
  async deleteDamaged(id: string): Promise<void> {
    const { damaged } = await this.listReadable();
    if (!damaged.some((record) => record.id === id)) throw new ContactConflictError();
    await this.write(id, "damaged", () => undefined);
  }

  async get(id: string): Promise<Contact> {
    const record = await this.read((store) => store.get(id));
    if (record === undefined) throw new ContactError("This contact no longer exists. Select another contact.");
    return validateContactKeyMaterial(parseContact(record));
  }

  /** Looks a contact up by address. Returns undefined when nobody is saved under it. */
  async findByEmail(email: string): Promise<Contact | undefined> {
    const record = await this.read((store) => store.index("email").get(normalizeEmail(email)));
    return record === undefined ? undefined : validateContactKeyMaterial(parseContact(record));
  }

  async create(name: string, email: string, armoredKey: string): Promise<Contact> {
    const details = normalizeContactDetails(name, email);
    const key = await normalizeContactKey(armoredKey);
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
    let normalized = await inspectContactKey(armoredKey);
    const previous = contact.key;
    const now = new Date().toISOString();
    if (previous.fingerprint === normalized.fingerprint) {
      return this.updateSameKey(contact, normalized, now);
    }
    // For a key this contact used before, count what was already known about it, so an older
    // copy cannot bring back a key its owner has revoked.
    const known = previous.changes.filter((change) => change.previousFingerprint === normalized.fingerprint);
    for (const change of known) {
      normalized = await mergePublicKeys(await inspectContactKey(change.previousPublicKeyArmored), normalized);
    }
    if (normalized.validity === "revoked" && known.length) {
      // The owner revoked a key this contact has already moved on from: it stops vouching for older mail.
      const updated: Contact = {
        ...contact, revision: revision + 1, updatedAt: now,
        key: { ...previous, changes: previous.changes.map((change) =>
          change.previousFingerprint === normalized.fingerprint
            ? { ...change, previousPublicKeyArmored: normalized.armoredKey, previousVerifiedAt: null } : change) }
      };
      await this.write(id, revision, () => updated);
      return updated;
    }
    if (normalized.validity !== "valid") throw new ContactError(describeUnusableKey(normalized.validity));
    assertKeyMatchesEmail(normalized, contact.email);
    const updated: Contact = {
      ...contact, revision: revision + 1, updatedAt: now,
      key: {
        publicKeyArmored: normalized.armoredKey, fingerprint: normalized.fingerprint,
        status: "changed", firstSeenAt: now, verifiedAt: null,
        // Keep the replaced key itself, so mail it signed can still be checked later.
        changes: [...previous.changes, {
          previousFingerprint: previous.fingerprint, previousPublicKeyArmored: previous.publicKeyArmored,
          previousName: contact.name, previousEmail: contact.email,
          fingerprint: normalized.fingerprint, changedAt: now, previousVerifiedAt: previous.verifiedAt
        }].slice(-CONTACT_MAX_KEY_CHANGES)
      }
    };
    await this.write(id, revision, () => updated);
    return updated;
  }

  /**
   * Takes in a newer copy of the key already saved. The decision is kept, but the owner's
   * added subkeys, addresses, expiry changes and revocations are merged in. Merging also
   * means an older copy cannot undo a revocation that was already recorded.
   */
  private async updateSameKey(contact: Contact, incoming: ParsedPublicKey, now: string): Promise<Contact> {
    const merged = await mergePublicKeys(await inspectContactKey(contact.key.publicKeyArmored), incoming);
    const revoked = merged.validity === "revoked";
    if (!revoked) assertKeyMatchesEmail(merged, contact.email);
    const updated: Contact = {
      ...contact, revision: contact.revision + 1, updatedAt: now,
      key: {
        ...contact.key, publicKeyArmored: merged.armoredKey,
        ...(revoked ? { status: "revoked" as const, verifiedAt: null } : {})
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
      assertKeyMatchesEmail(await inspectContactKey(key.publicKeyArmored), details.email);
      key = { ...key, status: withoutVerification(key.status), verifiedAt: null };
    }
    const updated: Contact = { ...contact, ...details, key, updatedAt: new Date().toISOString(), revision: revision + 1 };
    await this.write(id, revision, () => updated);
    return updated;
  }

  async delete(id: string, revision: number): Promise<void> {
    await this.current(id, revision);
    await this.write(id, revision, () => undefined);
  }

  private async current(id: string, revision: number): Promise<Contact> {
    const current = await this.get(id);
    if (current.revision !== revision) throw new ContactConflictError();
    return current;
  }

  private async read<T>(requestFor: (store: IDBObjectStore) => IDBRequest<T>): Promise<T> {
    const database = await this.open();
    try {
      return await new Promise<T>((resolve, reject) => {
        const transaction = database.transaction(STORE_NAME, "readonly");
        const request = requestFor(transaction.objectStore(STORE_NAME));
        transaction.oncomplete = () => resolve(request.result);
        transaction.onerror = () => reject(new ContactError("Unable to read saved contacts."));
        transaction.onabort = () => reject(new ContactError("Contact read was interrupted."));
      });
    } finally {
      database.close();
    }
  }

  /** `revision` is the one being replaced, null for a new contact, or "damaged" to skip checks the record cannot pass. */
  private async write(id: string, revision: number | null | "damaged", next: () => Contact | undefined): Promise<void> {
    const database = await this.open();
    try {
      await new Promise<void>((resolve, reject) => {
        const transaction = database.transaction(STORE_NAME, "readwrite");
        const store = transaction.objectStore(STORE_NAME);
        const request = store.get(id);
        let failure: Error | undefined;
        request.onsuccess = () => {
          try {
            if (revision !== "damaged") {
              const current = request.result === undefined ? undefined : parseContact(request.result);
              if (revision === null ? current !== undefined : current?.revision !== revision) throw new ContactConflictError();
            }
            const updated = next();
            if (updated) store.put(parseContact(updated));
            else store.delete(id);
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
        const request = this.factory.open(CONTACT_DATABASE_NAME, 1);
        let blocked = false;
        request.onupgradeneeded = () => {
          const store = request.result.createObjectStore(STORE_NAME, { keyPath: "id" });
          store.createIndex("email", "email", { unique: true });
          // One key belongs to one contact; reusing it under another address is almost certainly a mistake.
          store.createIndex("fingerprint", "key.fingerprint", { unique: true });
        };
        request.onblocked = () => { blocked = true; reject(new ContactError("Contact storage is blocked by another tab.")); };
        request.onsuccess = () => {
          if (blocked) request.result.close();
          else resolve(request.result);
        };
        request.onerror = () => reject(request.error);
      });
    } catch {
      throw new ContactError("Unable to open local contact storage.");
    }
  }
}
