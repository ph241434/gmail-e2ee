import type * as openpgp from "openpgp";
import type { ParsedPublicKey } from "../pgp/keys";
import {
  ContactError,
  inspectContactKey,
  isVerifiedContactKey,
  normalizeEmail,
  type Contact
} from "./contact";

/** Enough for To and CC on a real message, while bounding work on pasted input. */
export const MAX_RECIPIENTS = 50;

export type RecipientProblemReason = "no-contact" | "unverified" | "key-changed" | "key-expired" | "key-revoked" | "unreadable";

export interface ReadyRecipient {
  email: string;
  name: string;
  fingerprint: string;
  key: openpgp.PublicKey;
  /** True when the address is the user's own identity rather than a saved contact. */
  own: boolean;
  /** The saved contact the key came from, as it was when it was read. Absent for the user's own key or an unsaved one. */
  contact?: { id: string; revision: number };
}

export interface RecipientProblem {
  email: string;
  reason: RecipientProblemReason;
}

export interface RecipientResolution {
  ready: ReadyRecipient[];
  problems: RecipientProblem[];
}

/** The slice of ContactStore this module needs. */
export interface ContactLookup {
  findByEmail(email: string): Promise<Contact | undefined>;
  isRevoked(fingerprint: string): Promise<boolean>;
}

/** What is saved right now, read in one step. */
export interface ContactSnapshots {
  snapshot(): Promise<{ revisions: ReadonlyMap<string, number>; revoked: ReadonlySet<string> }>;
}

/**
 * Extracts addresses from a recipient field: "Alice <alice@x.test>, bob@y.test; ...".
 * Returns lowercase addresses without duplicates, in first-seen order.
 */
export function parseAddressList(value: string): string[] {
  const emails: string[] = [];
  for (const entry of value.split(/[,;\n]+/)) {
    const trimmed = entry.trim();
    if (!trimmed) continue;
    // The whole entry must be one address. "Alice <a@x.test> Bob <b@x.test>" has a separator
    // missing, and keeping only one of the two would silently leave someone out.
    const named = /^(?:"[^"]*"\s*|[^<>"@]*)<([^<>]*)>$/.exec(trimmed);
    const email = normalizeEmail(named ? named[1] : trimmed);
    if (email.length > 254 || !/^[^\s@<>"]+@[^\s@<>"]+\.[^\s@<>"]+$/.test(email)) {
      throw new ContactError(`"${trimmed}" is not a valid email address.`);
    }
    if (!emails.includes(email)) emails.push(email);
  }
  if (emails.length > MAX_RECIPIENTS) {
    throw new ContactError(`A message can have at most ${MAX_RECIPIENTS} recipients.`);
  }
  return emails;
}

/**
 * Finds the key to encrypt to for each address. An address is ready only if it is the
 * user's own, or a saved contact whose current key is verified. Everything else is
 * reported as a problem, and callers must not encrypt until there are none: sending to
 * some recipients in the clear, or silently dropping one, would both be worse.
 */
export async function resolveRecipients(
  contacts: ContactLookup,
  emails: string[],
  own?: ParsedPublicKey
): Promise<RecipientResolution> {
  // Every message is signed with the user's own key and encrypted to it.
  if (own && await contacts.isRevoked(own.fingerprint)) {
    throw new ContactError("Your own key was revoked. Rotate it in the key manager before sending.");
  }
  const resolution: RecipientResolution = { ready: [], problems: [] };
  for (const email of [...new Set(emails.map(normalizeEmail))]) {
    if (own?.emails.includes(email)) {
      resolution.ready.push({
        email, name: own.primaryUser.name, fingerprint: own.fingerprint, key: own.key, own: true
      });
      continue;
    }
    let contact: Contact | undefined;
    try {
      contact = await contacts.findByEmail(email);
    } catch {
      resolution.problems.push({ email, reason: "unreadable" });
      continue;
    }
    if (!contact) {
      resolution.problems.push({ email, reason: "no-contact" });
    } else if (contact.key.status === "revoked") {
      resolution.problems.push({ email, reason: "key-revoked" });
    } else if (!isVerifiedContactKey(contact, contact.key.fingerprint)) {
      resolution.problems.push({ email, reason: contact.key.status === "changed" ? "key-changed" : "unverified" });
    } else {
      const parsed = await inspectContactKey(contact.key.publicKeyArmored);
      if (parsed.validity !== "valid") {
        resolution.problems.push({ email, reason: parsed.validity === "revoked" ? "key-revoked" : "key-expired" });
        continue;
      }
      resolution.ready.push({
        email, name: contact.name, fingerprint: parsed.fingerprint, key: parsed.key, own: false,
        contact: { id: contact.id, revision: contact.revision }
      });
    }
  }
  return resolution;
}

/**
 * Checks every recipient again after encrypting and before the result is released. All of
 * them are compared with one snapshot, so no change can slip in between two of them. Any
 * change to a contact counts, not only its fingerprint: the owner may have withdrawn the
 * very subkey the message was just encrypted to.
 */
export async function assertRecipientsUnchanged(contacts: ContactSnapshots, ready: ReadyRecipient[]): Promise<void> {
  const { revisions, revoked } = await contacts.snapshot();
  const same = ready.every(({ own, fingerprint, contact }) => !revoked.has(fingerprint) &&
    (own || !contact || revisions.get(contact.id) === contact.revision));
  if (!same) throw new ContactError("A recipient's key or verification changed during encryption. Nothing was encrypted for sending; check the recipients and try again.");
}

export function describeRecipientProblem(problem: RecipientProblem): string {
  switch (problem.reason) {
    case "no-contact": return `${problem.email}: no saved contact. Import and verify their public key first.`;
    case "unverified": return `${problem.email}: key not verified yet. Compare its fingerprint first.`;
    case "key-changed": return `${problem.email}: key changed. Compare the new fingerprint first.`;
    case "key-expired": return `${problem.email}: key expired. Ask them for an updated public key.`;
    case "key-revoked": return `${problem.email}: key revoked by its owner. Ask them for their new public key.`;
    case "unreadable": return `${problem.email}: saved contact data could not be read.`;
  }
}
