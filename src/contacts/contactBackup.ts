// What a backup holds about contacts, and the rules for bringing it into a browser that may
// already have contacts of its own. Everything already here is kept. A backup can add contacts
// and take trust away, but never gives back trust that was withdrawn here.
import {
  inspectContactKey,
  isVerifiedContactKey,
  parseContact,
  validateContactKeyMaterial,
  withRevocations,
  type Contact
} from "./contact";
import { isOpenPgpFingerprint, mergePublicKeys, type ParsedPublicKey } from "../pgp/keys";

export interface ContactBackup {
  /** Every readable contact, with its verification and key history. */
  contacts: Contact[];
  /** Fingerprints of keys whose owners revoked them, including those no contact uses. */
  revoked: string[];
}

/** What is saved in this browser when a restore is planned. */
export interface SavedContacts extends ContactBackup {
  /** Records that fail their checks. They still hold their ID, address and key, and are never overwritten. */
  damaged: { id: string; email?: unknown; fingerprint?: unknown }[];
}

export interface ContactRestorePlan {
  /** Contacts that are not saved here yet, as they will be saved. */
  added: Contact[];
  /** Contacts saved here that lose their verification, because of something the backup knows. */
  withdrawn: Contact[];
  /** Contacts in the backup that differ from the ones saved here, which stay as they are. */
  different: Contact[];
  /** Every key known to be revoked, here or in the backup. */
  revoked: string[];
}

export class ContactBackupError extends Error {
  constructor() {
    super("The contacts in this backup are damaged, so nothing was restored.");
    this.name = "ContactBackupError";
  }
}

/** Checks the contacts of a backup like saved ones. One that fails is left out and counted. */
export async function readContactBackup(candidate: unknown): Promise<ContactBackup & { unreadable: number }> {
  const { contacts: records, revoked } = (candidate ?? {}) as Partial<Record<keyof ContactBackup, unknown>>;
  if (!Array.isArray(records) || !Array.isArray(revoked) ||
      !revoked.every((value): value is string => typeof value === "string" && isOpenPgpFingerprint(value))) {
    throw new ContactBackupError();
  }
  const revokedKeys = new Set(revoked);
  const contacts: Contact[] = [];
  let unreadable = 0;
  for (const record of records) {
    try {
      contacts.push(await validateContactKeyMaterial(withRevocations(parseContact(record), revokedKeys)));
    } catch {
      unreadable += 1;
    }
  }
  return { contacts, revoked, unreadable };
}

export async function planContactRestore(backup: ContactBackup, saved: SavedContacts, now: string): Promise<ContactRestorePlan> {
  const evidence = await collectEvidence([...saved.contacts, ...backup.contacts]);
  const revoked = new Set([...saved.revoked, ...backup.revoked]);
  for (const [fingerprint, key] of evidence) if (key.validity === "revoked") revoked.add(fingerprint);
  const applyOwnerDecisions = async (contact: Contact) =>
    withRevocations(await withAddressWithdrawals(contact, evidence), revoked);

  const added: Contact[] = [];
  const different: Contact[] = [];
  const taken = new Set<unknown>();
  const claim = (...names: unknown[]) => names.forEach((name) => taken.add(name));
  for (const { id, email, key } of saved.contacts) claim(id, email, key.fingerprint);
  for (const { id, email, fingerprint } of saved.damaged) claim(id, email, fingerprint);
  for (const contact of backup.contacts) {
    const names = [contact.id, contact.email, contact.key.fingerprint];
    if (names.some((name) => taken.has(name))) {
      if (!saved.contacts.some((other) => isSameDecision(other, contact))) different.push(contact);
      continue;
    }
    claim(...names);
    added.push(withoutDistrustedKeys(await applyOwnerDecisions(contact), saved.contacts));
  }

  const withdrawn: Contact[] = [];
  for (const contact of saved.contacts) {
    let updated = await applyOwnerDecisions(contact);
    const later = backup.contacts.find((other) => other.id === contact.id);
    if (later && wasWithdrawnLater(contact, later) && updated.key.status === "verified") {
      updated = { ...updated, key: { ...updated.key, status: "unverified", verifiedAt: null } };
    }
    if (JSON.stringify(updated) !== JSON.stringify(contact)) {
      withdrawn.push({ ...updated, revision: contact.revision + 1, updatedAt: now });
    }
  }
  return { added, withdrawn, different, revoked: [...revoked] };
}

/** Everything each key's owner is known to have published, where the copies seen differ. */
async function collectEvidence(contacts: Contact[]): Promise<Map<string, ParsedPublicKey>> {
  const copies = new Map<string, Set<string>>();
  const add = (fingerprint: string, armoredKey: string) => {
    copies.set(fingerprint, (copies.get(fingerprint) ?? new Set()).add(armoredKey));
  };
  for (const { key } of contacts) {
    add(key.fingerprint, key.publicKeyArmored);
    for (const change of key.changes) add(change.previousFingerprint, change.previousPublicKeyArmored);
  }
  const evidence = new Map<string, ParsedPublicKey>();
  for (const [fingerprint, armoredKeys] of copies) {
    if (armoredKeys.size < 2) continue;
    const [first, ...others] = await Promise.all([...armoredKeys].map(inspectContactKey));
    let merged = first;
    for (const other of others) merged = await mergePublicKeys(merged, other);
    evidence.set(fingerprint, merged);
  }
  return evidence;
}

/** Ends trust for an address its owner withdrew from a key, if another copy of the key shows that. */
async function withAddressWithdrawals(contact: Contact, evidence: Map<string, ParsedPublicKey>): Promise<Contact> {
  const { key } = contact;
  const known = evidence.get(key.fingerprint);
  const withdrawn = key.status !== "revoked" && known !== undefined && !known.emails.includes(contact.email);
  const changes = await Promise.all(key.changes.map(async (change) => {
    const merged = evidence.get(change.previousFingerprint);
    const owner = change.previousEmail ?? contact.email;
    if (!merged || change.previousVerifiedAt === null || merged.emails.includes(owner)) return change;
    // An older entry may never have carried the address it falls back to. Then nothing was withdrawn.
    if (!(await inspectContactKey(change.previousPublicKeyArmored)).emails.includes(owner)) return change;
    return { ...change, previousPublicKeyArmored: merged.armoredKey, previousVerifiedAt: null };
  }));
  return {
    ...contact,
    key: {
      ...key, changes,
      ...(withdrawn ? { publicKeyArmored: known.armoredKey, status: "revoked" as const, verifiedAt: null } : {})
    }
  };
}

/** Adds nothing back that a contact saved here has replaced, or that is no longer verified here. */
function withoutDistrustedKeys(contact: Contact, saved: Contact[]): Contact {
  const { key } = contact;
  const changes = saved.flatMap((other) => other.key.changes);
  const replaced = new Set(changes.map((change) => change.previousFingerprint));
  const distrusted = new Set([
    ...changes.filter((change) => change.previousVerifiedAt === null).map((change) => change.previousFingerprint),
    ...saved.filter((other) => other.key.status !== "verified").map((other) => other.key.fingerprint)
  ]);
  return {
    ...contact,
    key: {
      ...key,
      ...(key.status === "verified" && replaced.has(key.fingerprint) ? { status: "unverified" as const, verifiedAt: null } : {}),
      changes: key.changes.map((change) =>
        distrusted.has(change.previousFingerprint) ? { ...change, previousVerifiedAt: null } : change)
    }
  };
}

/** True if the backup holds the same contact at a later point, by when its key here was no longer verified. */
function wasWithdrawnLater(here: Contact, inBackup: Contact): boolean {
  return here.key.verifiedAt !== null && Date.parse(inBackup.updatedAt) > Date.parse(here.key.verifiedAt) &&
    !isVerifiedContactKey(inBackup, here.key.fingerprint);
}

function isSameDecision(left: Contact, right: Contact): boolean {
  return left.name === right.name && left.email === right.email &&
    left.key.fingerprint === right.key.fingerprint && left.key.status === right.key.status;
}
