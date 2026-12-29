import {
  isOpenPgpFingerprint,
  parsePublicKey,
  parseRetiredPublicKey,
  readAnyPublicKey,
  type ParsedPublicKey
} from "../pgp/keys";

/**
 * "revoked" means the owner withdrew the key, or this address from the key. It cannot be
 * verified again for this address.
 */
export type ContactTrustStatus = "unverified" | "verified" | "changed" | "revoked";

/** History is capped so a contact record cannot grow without bound. */
export const CONTACT_MAX_KEY_CHANGES = 20;

export interface ContactKeyChange {
  previousFingerprint: string;
  /** The replaced public key, kept so mail it signed can still be checked. */
  previousPublicKeyArmored: string;
  /** Whom the replaced key was saved for. Later edits to the contact must not move it to someone else. */
  previousName?: string;
  previousEmail?: string;
  fingerprint: string;
  changedAt: string;
  previousVerifiedAt: string | null;
}

/** One OpenPGP public key covers both encryption (subkey) and signature verification (primary). */
export interface ContactKey {
  publicKeyArmored: string;
  fingerprint: string;
  status: ContactTrustStatus;
  firstSeenAt: string;
  verifiedAt: string | null;
  /**
   * When the user or the key's owner last changed whether this key is trusted. Unlike the contact's
   * `updatedAt`, a new name does not move it. Absent in records from before it was kept.
   */
  decidedAt?: string;
  changes: ContactKeyChange[];
}

export interface Contact {
  version: 2;
  id: string;
  name: string;
  email: string;
  revision: number;
  createdAt: string;
  updatedAt: string;
  key: ContactKey;
}

export class ContactError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "ContactError";
  }
}

export function isVerifiedContactKey(contact: Contact, fingerprint: string | undefined): boolean {
  const key = contact.key;
  return key.status === "verified" && key.verifiedAt !== null && key.fingerprint === fingerprint;
}

/**
 * Previous keys that the user had verified before they were replaced, newest first.
 * Only these may vouch for older mail; a replaced key that was never verified proves nothing.
 * A key can appear more than once if the contact returned to it. Only its latest entry
 * counts, so a verification the user withdrew does not come back from an earlier one.
 */
export function getPreviouslyVerifiedKeys(contact: Contact): ContactKeyChange[] {
  const latest = new Map<string, ContactKeyChange>();
  for (const change of contact.key.changes) {
    latest.delete(change.previousFingerprint);
    latest.set(change.previousFingerprint, change);
  }
  return [...latest.values()].filter((change) => change.previousVerifiedAt !== null).reverse();
}

/**
 * Applies revocations recorded for a key anywhere, whichever contact they arrived through:
 * the contact no longer vouches for or receives anything with that key.
 */
export function withRevocations(contact: Contact, revoked: ReadonlySet<string>): Contact {
  const { key } = contact;
  const current = revoked.has(key.fingerprint);
  if (!current && !key.changes.some((change) => revoked.has(change.previousFingerprint))) return contact;
  return {
    ...contact,
    key: {
      ...key,
      ...(current ? { status: "revoked" as const, verifiedAt: null } : {}),
      changes: key.changes.map((change) =>
        revoked.has(change.previousFingerprint) ? { ...change, previousVerifiedAt: null } : change)
    }
  };
}

/** The latest moment at which trust in the current key can have changed. */
export function lastDecidedAt({ key, updatedAt }: Contact): string {
  return key.decidedAt ?? updatedAt;
}

export function normalizeEmail(email: string): string {
  return email.trim().toLowerCase();
}

export function normalizeContactDetails(name: string, email: string) {
  const normalizedName = name.trim();
  const normalizedEmail = normalizeEmail(email);
  if (!normalizedName || normalizedName.length > 80 || /[\x00-\x1f\x7f]/.test(normalizedName)) {
    throw new ContactError("Contact name must contain 1 to 80 characters without control characters.");
  }
  if (normalizedEmail.length > 254 || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(normalizedEmail)) {
    throw new ContactError("Enter a valid contact email address.");
  }
  return { name: normalizedName, email: normalizedEmail };
}

export async function normalizeContactKey(armoredKey: string): Promise<ParsedPublicKey> {
  try {
    return await parsePublicKey(armoredKey);
  } catch (error) {
    throw new ContactError(error instanceof Error ? error.message : "Invalid public key.");
  }
}

/** Reads a saved key whatever its validity, so an expired or revoked one can still be handled. */
export async function inspectContactKey(armoredKey: string): Promise<ParsedPublicKey> {
  try {
    return await readAnyPublicKey(armoredKey);
  } catch (error) {
    throw new ContactError(error instanceof Error ? error.message : "Invalid public key.");
  }
}

/**
 * The contact email must be one of the key's self-signed user IDs, so a key published
 * for one address cannot silently be saved under another.
 */
export function assertKeyMatchesEmail(key: ParsedPublicKey, email: string): void {
  if (!key.emails.includes(email)) {
    throw new ContactError(`This key has no user ID for ${email}. Its addresses: ${key.emails.join(", ") || "none"}.`);
  }
}

export async function validateContactKeyMaterial(contact: Contact): Promise<Contact> {
  const parsed = await inspectContactKey(contact.key.publicKeyArmored);
  if (parsed.fingerprint !== contact.key.fingerprint) {
    throw new ContactError("Saved contact fingerprint does not match its public key.");
  }
  if (contact.key.status !== "revoked") assertKeyMatchesEmail(parsed, contact.email);
  for (const change of contact.key.changes) {
    let previous: Awaited<ReturnType<typeof parseRetiredPublicKey>>;
    try {
      previous = await parseRetiredPublicKey(change.previousPublicKeyArmored);
    } catch {
      throw new ContactError("Saved contact key history contains an unreadable previous key.");
    }
    if (previous.fingerprint !== change.previousFingerprint) {
      throw new ContactError("Saved contact key history does not match its previous public key.");
    }
  }
  return contact;
}

export function parseContact(candidate: unknown): Contact {
  if (!isRecord(candidate) || candidate.version !== 2 ||
      typeof candidate.id !== "string" || !candidate.id || candidate.id.length > 100 ||
      typeof candidate.name !== "string" || typeof candidate.email !== "string" ||
      !Number.isSafeInteger(candidate.revision) || (candidate.revision as number) < 1 ||
      !isTimestamp(candidate.createdAt) || !isTimestamp(candidate.updatedAt)) {
    throw new ContactError("Saved contact data is invalid or unsupported.");
  }
  const details = normalizeContactDetails(candidate.name, candidate.email);
  if (details.name !== candidate.name || details.email !== candidate.email) {
    throw new ContactError("Saved contact data is invalid.");
  }
  return {
    version: 2, id: candidate.id, ...details, revision: candidate.revision as number,
    createdAt: candidate.createdAt, updatedAt: candidate.updatedAt, key: parseKey(candidate.key)
  };
}

function parseKey(candidate: unknown): ContactKey {
  if (!isRecord(candidate) || typeof candidate.publicKeyArmored !== "string" ||
      !isFingerprint(candidate.fingerprint) || !isTimestamp(candidate.firstSeenAt) ||
      !["unverified", "verified", "changed", "revoked"].includes(String(candidate.status)) ||
      !(candidate.verifiedAt === null || isTimestamp(candidate.verifiedAt)) ||
      !(candidate.decidedAt === undefined || isTimestamp(candidate.decidedAt)) ||
      (candidate.status === "verified") !== (candidate.verifiedAt !== null) ||
      !Array.isArray(candidate.changes) || candidate.changes.length > CONTACT_MAX_KEY_CHANGES) {
    throw new ContactError("Saved contact key data is invalid.");
  }
  const changes = candidate.changes.map((change: unknown): ContactKeyChange => {
    if (!isRecord(change) || !isFingerprint(change.previousFingerprint) ||
        typeof change.previousPublicKeyArmored !== "string" ||
        !isOptionalText(change.previousName, 80) || !isOptionalText(change.previousEmail, 254) ||
        !isFingerprint(change.fingerprint) || !isTimestamp(change.changedAt) ||
        !(change.previousVerifiedAt === null || isTimestamp(change.previousVerifiedAt))) {
      throw new ContactError("Saved contact key history is invalid.");
    }
    return {
      previousFingerprint: change.previousFingerprint,
      previousPublicKeyArmored: change.previousPublicKeyArmored,
      ...(change.previousName === undefined ? {} : { previousName: change.previousName }),
      ...(change.previousEmail === undefined ? {} : { previousEmail: change.previousEmail }),
      fingerprint: change.fingerprint,
      changedAt: change.changedAt, previousVerifiedAt: change.previousVerifiedAt
    };
  });
  if (changes.some((change, index) => change.previousFingerprint === change.fingerprint ||
      (index > 0 && changes[index - 1].fingerprint !== change.previousFingerprint))) {
    throw new ContactError("Saved contact key history is inconsistent.");
  }
  if (changes.length && changes.at(-1)!.fingerprint !== candidate.fingerprint) {
    throw new ContactError("Saved contact key history does not match its current fingerprint.");
  }
  if (candidate.status === "changed" && !changes.length) {
    throw new ContactError("Changed contact key is missing its history.");
  }
  return {
    publicKeyArmored: candidate.publicKeyArmored, fingerprint: candidate.fingerprint,
    status: candidate.status as ContactTrustStatus, firstSeenAt: candidate.firstSeenAt,
    verifiedAt: candidate.verifiedAt as string | null,
    ...(candidate.decidedAt === undefined ? {} : { decidedAt: candidate.decidedAt as string }), changes
  };
}

function isFingerprint(value: unknown): value is string {
  return typeof value === "string" && isOpenPgpFingerprint(value);
}

function isOptionalText(value: unknown, maxLength: number): value is string | undefined {
  return value === undefined || (typeof value === "string" && value.length > 0 && value.length <= maxLength);
}

function isTimestamp(value: unknown): value is string {
  return typeof value === "string" && !Number.isNaN(Date.parse(value)) &&
    new Date(value).toISOString() === value;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}
