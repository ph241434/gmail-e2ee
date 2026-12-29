// What a backup holds about contacts, and the rules for bringing it into a browser that may
// already have contacts of its own. Everything already here is kept, except where the backup
// shows that a key's owner has cancelled something. A backup can add contacts and take trust
// away, but never gives back trust that was withdrawn here.
import {
  inspectContactKey,
  isVerifiedContactKey,
  lastDecidedAt,
  parseContact,
  validateContactKeyMaterial,
  withRevocations,
  type Contact
} from "./contact";
import { adoptCancellations, isOpenPgpFingerprint } from "../pgp/keys";
import { isAddressWithdrawn, parseWithdrawal, type KeyWithdrawal } from "./withdrawals";

export interface ContactBackup {
  /** Every readable contact, with its verification and key history. */
  contacts: Contact[];
  /** Fingerprints of keys whose owners revoked them, including those no contact uses. */
  revoked: string[];
  /** What owners cancelled in keys that no contact holds any more. */
  withdrawals?: KeyWithdrawal[];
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
  /** Contacts saved here whose key, as its owner changed it, is taken from the backup. Their verification stays. */
  updated: Contact[];
  /** Contacts in the backup that differ from the ones saved here, which stay as they are. */
  different: Contact[];
  /** Every key known to be revoked, here or in the backup. */
  revoked: string[];
  /** Everything remembered about keys without a contact, here or in the backup. */
  withdrawals: KeyWithdrawal[];
}

export class ContactBackupError extends Error {
  constructor() {
    super("The contacts in this backup are damaged, so nothing was restored.");
    this.name = "ContactBackupError";
  }
}

/** Checks the contacts of a backup like saved ones. One that fails is left out and counted. */
export async function readContactBackup(candidate: unknown): Promise<ContactBackup & { unreadable: number }> {
  const { contacts: records, revoked, withdrawals: remembered = [] } = (candidate ?? {}) as Partial<Record<keyof ContactBackup, unknown>>;
  if (!Array.isArray(records) || !Array.isArray(revoked) || !Array.isArray(remembered) ||
      !revoked.every((value): value is string => typeof value === "string" && isOpenPgpFingerprint(value))) {
    throw new ContactBackupError();
  }
  const withdrawals: KeyWithdrawal[] = [];
  for (const record of remembered) {
    const withdrawal = await parseWithdrawal(record);
    if (!withdrawal) throw new ContactBackupError();
    withdrawals.push(withdrawal);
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
  return { contacts, revoked, withdrawals, unreadable };
}

export async function planContactRestore(backup: ContactBackup, saved: SavedContacts, now: string): Promise<ContactRestorePlan> {
  const withdrawals = [...saved.withdrawals ?? [], ...backup.withdrawals ?? []];
  const copies = collectCopies([...saved.contacts, ...backup.contacts], withdrawals);
  const revoked = new Set([...saved.revoked, ...backup.revoked]);
  for (const [fingerprint, armoredKeys] of copies) {
    if (armoredKeys.size < 2 || revoked.has(fingerprint)) continue;
    for (const armoredKey of armoredKeys) {
      if ((await inspectContactKey(armoredKey)).validity === "revoked") revoked.add(fingerprint);
    }
  }
  const applyOwnerDecisions = async (contact: Contact) =>
    withRevocations(await withCancellations(contact, copies, withdrawals), revoked);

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
  const updatedKeys: Contact[] = [];
  for (const contact of saved.contacts) {
    let updated = await applyOwnerDecisions(contact);
    const later = backup.contacts.find((other) => other.id === contact.id);
    if (later && wasWithdrawnLater(contact, later) && updated.key.status === "verified") {
      updated = { ...updated, key: { ...updated.key, status: "unverified", verifiedAt: null } };
    }
    if (JSON.stringify(updated) !== JSON.stringify(contact)) {
      const decidedAt = updated.key.status === contact.key.status ? lastDecidedAt(contact) : now;
      (hasLostTrust(contact, updated) ? withdrawn : updatedKeys).push({
        ...updated, key: { ...updated.key, decidedAt }, revision: contact.revision + 1, updatedAt: now
      });
    }
  }
  return { added, withdrawn, updated: updatedKeys, different, revoked: [...revoked], withdrawals };
}

/** Every distinct copy of each key, by fingerprint. */
export function collectCopies(contacts: Contact[], withdrawals: KeyWithdrawal[]): Map<string, Set<string>> {
  const copies = new Map<string, Set<string>>();
  const add = (fingerprint: string, armoredKey: string) => {
    copies.set(fingerprint, (copies.get(fingerprint) ?? new Set()).add(armoredKey));
  };
  for (const { key } of contacts) {
    add(key.fingerprint, key.publicKeyArmored);
    for (const change of key.changes) add(change.previousFingerprint, change.previousPublicKeyArmored);
  }
  for (const { fingerprint, publicKeyArmored } of withdrawals) add(fingerprint, publicKeyArmored);
  return copies;
}

/** Takes in what other copies of the contact's keys show their owner has cancelled, and ends trust for a withdrawn address. */
async function withCancellations(contact: Contact, copies: Map<string, Set<string>>, withdrawals: KeyWithdrawal[]): Promise<Contact> {
  const { key } = contact;
  const adopt = async (fingerprint: string, armoredKey: string) => {
    const others = [...copies.get(fingerprint) ?? []].filter((copy) => copy !== armoredKey);
    return others.length ? adoptCancellations(armoredKey, others) : undefined;
  };
  const updated = await adopt(key.fingerprint, key.publicKeyArmored);
  const withdrawn = key.status !== "revoked" && ((updated !== undefined && !updated.emails.includes(contact.email)) ||
    await isAddressWithdrawn(withdrawals, key.fingerprint, contact.email));
  const changes = await Promise.all(key.changes.map(async (change) => {
    const { previousFingerprint, previousPublicKeyArmored } = change;
    const owner = change.previousEmail ?? contact.email;
    const newer = await adopt(previousFingerprint, previousPublicKeyArmored);
    const ended = change.previousVerifiedAt !== null && (await isAddressWithdrawn(withdrawals, previousFingerprint, owner) ||
      // An older entry may never have carried the address it falls back to. Then nothing was withdrawn.
      (newer !== undefined && !newer.emails.includes(owner) && (await inspectContactKey(previousPublicKeyArmored)).emails.includes(owner)));
    return {
      ...change,
      ...(newer ? { previousPublicKeyArmored: newer.armoredKey } : {}),
      ...(ended ? { previousVerifiedAt: null } : {})
    };
  }));
  return {
    ...contact,
    key: {
      ...key, changes,
      ...(updated ? { publicKeyArmored: updated.armoredKey } : {}),
      ...(withdrawn ? { status: "revoked" as const, verifiedAt: null } : {})
    }
  };
}

/** True if any verification in `before`, of the current key or an earlier one, is gone in `after`. */
function hasLostTrust(before: Contact, after: Contact): boolean {
  return before.key.status !== after.key.status ||
    before.key.changes.some((change, index) => change.previousVerifiedAt !== after.key.changes[index].previousVerifiedAt);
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

/** True if trust in the same contact was decided later in the backup, and the key here was not verified there from then on. */
function wasWithdrawnLater(here: Contact, inBackup: Contact): boolean {
  return here.key.verifiedAt !== null && Date.parse(lastDecidedAt(inBackup)) > Date.parse(here.key.verifiedAt) &&
    !isVerifiedContactKey(inBackup, here.key.fingerprint);
}

function isSameDecision(left: Contact, right: Contact): boolean {
  return left.name === right.name && left.email === right.email &&
    left.key.fingerprint === right.key.fingerprint && left.key.status === right.key.status;
}
