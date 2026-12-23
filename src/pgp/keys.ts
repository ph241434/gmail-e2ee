import * as openpgp from "openpgp";

/** v4 fingerprints are 20 bytes; v6 fingerprints (RFC 9580) are 32 bytes. */
const FINGERPRINT_PATTERN = /^(?:[0-9A-F]{40}|[0-9A-F]{64})$/;

/**
 * Pinned library settings. v4 keys keep GnuPG, Thunderbird, Proton, Mailvelope and
 * FlowCrypt able to read our mail; v6 keys are not supported by GnuPG (LibrePGP).
 */
export const OPENPGP_CONFIG: openpgp.PartialConfig = {
  v6Keys: false,
  aeadProtect: false,
  allowUnauthenticatedMessages: false,
  allowUnauthenticatedStream: false,
  // Anyone with the public key can send a small message that expands enormously.
  maxDecompressedMessageSize: 32 * 1024 * 1024
};

/** Key methods take a full Config rather than a PartialConfig. */
function fullConfig(): openpgp.Config {
  return { ...openpgp.config, ...OPENPGP_CONFIG } as openpgp.Config;
}

export interface IdentityDetails {
  name: string;
  email: string;
}

/** "unusable" means the key itself is fine but has no current signing or encryption key. */
export type KeyValidity = "valid" | "expired" | "revoked" | "unusable";

export interface ParsedPublicKey {
  key: openpgp.PublicKey;
  /** Re-serialized armor, so whitespace or comment differences never change stored data. */
  armoredKey: string;
  fingerprint: string;
  emails: string[];
  primaryUser: IdentityDetails;
  /** Whether the key may be used for new mail. Keys from parsePublicKey are always "valid". */
  validity: KeyValidity;
}

export class OpenPgpKeyError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "OpenPgpKeyError";
  }
}

/** Generates an Ed25519 signing primary key with a Cv25519 encryption subkey. */
export async function generateIdentityKey(details: IdentityDetails): Promise<openpgp.PrivateKey> {
  const { privateKey } = await openpgp.generateKey({
    userIDs: [normalizeIdentityDetails(details)],
    type: "ecc",
    curve: "curve25519Legacy",
    format: "object",
    config: OPENPGP_CONFIG
  });
  return privateKey;
}

/** Parses a public key and requires that it can be used for new mail. */
export async function parsePublicKey(armoredKey: string): Promise<ParsedPublicKey> {
  return requireUsable(await readAnyPublicKey(armoredKey));
}

/**
 * Parses a public key whatever its validity. Saved keys go through this: a key that has
 * since expired or been revoked must still be recognised, shown, replaced and deleted.
 */
export async function readAnyPublicKey(armoredKey: string): Promise<ParsedPublicKey> {
  let key: openpgp.Key;
  try {
    key = await openpgp.readKey({ armoredKey: armoredKey.trim(), config: OPENPGP_CONFIG });
  } catch {
    throw new OpenPgpKeyError("Enter a valid armored OpenPGP public key.");
  }
  // readKey also accepts private keys; refuse them so secret material is never stored as a contact.
  if (key.isPrivate()) {
    throw new OpenPgpKeyError("This is a private key. Paste only the public key.");
  }
  return inspectPublicKey(key);
}

/** Describes a key and requires that it can be used for new mail. */
export async function describePublicKey(key: openpgp.PublicKey): Promise<ParsedPublicKey> {
  return requireUsable(await inspectPublicKey(key));
}

export function describeUnusableKey(validity: Exclude<KeyValidity, "valid">): string {
  switch (validity) {
    case "expired": return "This public key has expired.";
    case "revoked": return "This public key has been revoked by its owner.";
    case "unusable": return "This public key must have valid encryption and signing keys.";
  }
}

function requireUsable(parsed: ParsedPublicKey): ParsedPublicKey {
  if (parsed.validity !== "valid") throw new OpenPgpKeyError(describeUnusableKey(parsed.validity));
  return parsed;
}

async function checkValidity(key: openpgp.PublicKey): Promise<KeyValidity> {
  // Counts only revocations that carry the owner's valid signature.
  if (await key.isRevoked(undefined, undefined, new Date(), fullConfig())) return "revoked";
  try {
    await key.verifyPrimaryKey(undefined, undefined, fullConfig());
  } catch {
    return "expired";
  }
  try {
    await key.getEncryptionKey(undefined, undefined, undefined, fullConfig());
    await key.getSigningKey(undefined, undefined, undefined, fullConfig());
  } catch {
    return "unusable";
  }
  return "valid";
}

/** Adds what a newer copy of the same key brings. Revocations are only ever added, never lost. */
export async function mergePublicKeys(saved: ParsedPublicKey, incoming: ParsedPublicKey): Promise<ParsedPublicKey> {
  return inspectPublicKey(await saved.key.update(incoming.key, new Date(), fullConfig()));
}

/** Describes a key whatever its validity. Throws only if no user ID is signed by the key itself. */
export async function inspectPublicKey(key: openpgp.PublicKey): Promise<ParsedPublicKey> {
  const publicKey = key.isPrivate() ? key.toPublic() : key;
  const validity = await checkValidity(publicKey);
  let primary: Awaited<ReturnType<openpgp.PublicKey["getPrimaryUser"]>>;
  try {
    primary = await publicKey.getPrimaryUser(undefined, undefined, fullConfig())
      // A key that is no longer usable may have no current user ID. Ignoring dates still
      // finds whose key it was, so it can be shown and replaced.
      .catch((error: unknown) => {
        if (validity === "valid") throw error;
        return publicKey.getPrimaryUser(null as unknown as undefined, undefined, fullConfig());
      });
  } catch {
    throw new OpenPgpKeyError("This public key is revoked, expired, or has no valid self-signature.");
  }
  // Anyone can append a user ID packet to someone else's key, so count only addresses
  // carrying a valid, unrevoked self-signature from the key owner.
  const emails: string[] = [];
  for (const user of publicKey.users) {
    const email = user.userID?.email?.trim().toLowerCase();
    if (email && await hasValidSelfSignature(user)) emails.push(email);
  }
  return {
    key: publicKey,
    armoredKey: publicKey.armor(fullConfig()),
    fingerprint: normalizeFingerprint(publicKey.getFingerprint()),
    validity,
    emails: [...new Set(emails)],
    primaryUser: {
      name: primary.user.userID?.name ?? "",
      email: primary.user.userID?.email?.toLowerCase() ?? ""
    }
  };
}

/**
 * Parses a key that was replaced earlier. It may since have expired or been revoked,
 * so only its structure and fingerprint are checked, never its current validity.
 */
export async function parseRetiredPublicKey(armoredKey: string): Promise<{ key: openpgp.PublicKey; fingerprint: string }> {
  let key: openpgp.Key;
  try {
    key = await openpgp.readKey({ armoredKey: armoredKey.trim(), config: OPENPGP_CONFIG });
  } catch {
    throw new OpenPgpKeyError("A saved previous public key is not valid OpenPGP data.");
  }
  if (key.isPrivate()) throw new OpenPgpKeyError("A saved previous key contains private key material.");
  return { key, fingerprint: normalizeFingerprint(key.getFingerprint()) };
}

async function hasValidSelfSignature(user: openpgp.User): Promise<boolean> {
  try {
    // Present at runtime (throws unless a valid self-certification exists) but missing from the typings.
    await (user as unknown as { verify(date: Date, config: openpgp.Config): Promise<true> }).verify(new Date(), fullConfig());
    return true;
  } catch {
    return false;
  }
}

export function normalizeIdentityDetails(details: IdentityDetails): IdentityDetails {
  const name = details.name.trim();
  const email = details.email.trim().toLowerCase();
  if (!name || name.length > 80 || /[\x00-\x1f\x7f<>]/.test(name)) {
    throw new OpenPgpKeyError("Name must contain 1 to 80 characters without control characters or angle brackets.");
  }
  if (email.length > 254 || !/^[^\s@<>]+@[^\s@<>]+\.[^\s@<>]+$/.test(email)) {
    throw new OpenPgpKeyError("Enter a valid email address.");
  }
  return { name, email };
}

export function normalizeFingerprint(value: string): string {
  return value.replace(/\s+/g, "").toUpperCase();
}

export function isOpenPgpFingerprint(value: string): boolean {
  return FINGERPRINT_PATTERN.test(value);
}

/** Groups of four hex digits, matching how GnuPG and most clients display fingerprints. */
export function formatFingerprint(fingerprint: string): string {
  const groups = normalizeFingerprint(fingerprint).match(/.{1,4}/g) ?? [];
  const half = Math.ceil(groups.length / 2);
  return `${groups.slice(0, half).join(" ")}  ${groups.slice(half).join(" ")}`;
}
