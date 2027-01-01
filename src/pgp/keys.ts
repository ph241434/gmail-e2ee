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
  /** False when no user ID carries a valid self-signature, for example because the owner withdrew them all. */
  hasIdentity: boolean;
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
  return inspectPublicKey(await withOwnSubkeys(key));
}

/**
 * Leaves out every subkey, and every signature on a subkey, that the key's owner did not make.
 * Expired and revoked subkeys stay: they are still the owner's, and older mail may need them.
 */
async function withOwnSubkeys(key: openpgp.Key): Promise<openpgp.Key> {
  const primary = key.keyPacket;
  const { subkeyBinding, subkeyRevocation } = openpgp.enums.signature;
  const madeByOwner = async (signature: openpgp.SignaturePacket, type: openpgp.enums.signature, bind: unknown) => {
    try {
      // Without a date, only who made the signature counts, not whether it has expired.
      await signature.verify(primary, type, { key: primary, bind }, null as unknown as undefined, false, fullConfig());
      return true;
    } catch {
      return false;
    }
  };
  const keep = async (signatures: openpgp.SignaturePacket[], type: openpgp.enums.signature, bind: unknown) => {
    const own = await Promise.all(signatures.map((signature) => madeByOwner(signature, type, bind)));
    return signatures.filter((_, index) => own[index]);
  };
  for (const subkey of key.subkeys) {
    subkey.bindingSignatures = await keep(subkey.bindingSignatures, subkeyBinding, subkey.keyPacket);
    subkey.revocationSignatures = await keep(subkey.revocationSignatures, subkeyRevocation, subkey.keyPacket);
  }
  key.subkeys = key.subkeys.filter((subkey) => subkey.bindingSignatures.length > 0);
  return key;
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
  if (parsed.validity !== "valid" && !parsed.hasIdentity) {
    throw new OpenPgpKeyError("This public key is revoked, expired, or has no valid self-signature.");
  }
  if (parsed.validity !== "valid") throw new OpenPgpKeyError(describeUnusableKey(parsed.validity));
  return parsed;
}

/**
 * Without a date, every revocation that carries the owner's valid signature counts, also one from
 * a computer whose clock is ahead. Waiting for its date would leave the key trusted until then,
 * and nothing would look again. The typings require a date.
 */
const ANY_DATE = null as unknown as Date;

function isKeyRevoked(key: openpgp.Key): Promise<boolean> {
  return key.isRevoked(undefined, undefined, ANY_DATE, fullConfig());
}

async function checkValidity(key: openpgp.PublicKey): Promise<KeyValidity> {
  if (await isKeyRevoked(key)) return "revoked";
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

/**
 * Whether this exact key or subkey may sign today. That a signature verifies does not show it:
 * OpenPGP.js asks whether the key was valid on the date in the signature, which the signer chose.
 */
export async function canSignNow(key: openpgp.PublicKey, keyId: openpgp.KeyID): Promise<boolean> {
  try {
    await key.getSigningKey(keyId, new Date(), undefined, fullConfig());
    return true;
  } catch {
    return false;
  }
}

/** Adds what a newer copy of the same key brings. Revocations are only ever added, never lost. */
export async function mergePublicKeys(saved: ParsedPublicKey, incoming: ParsedPublicKey): Promise<ParsedPublicKey> {
  return inspectPublicKey(await saved.key.update(incoming.key, new Date(), fullConfig()));
}

/**
 * The copy in `armoredKey` with what the other copies add, but only if they show that its owner
 * has since cancelled something in it: the key, a subkey, an address, or part of its lifetime.
 * Otherwise undefined, because older copies may hold what the owner has dropped since.
 */
export async function adoptCancellations(armoredKey: string, otherCopies: Iterable<string>): Promise<ParsedPublicKey | undefined> {
  const own = await readAnyPublicKey(armoredKey);
  // Read before merging. Copies share their signatures, and checking one marks it for all of them.
  const before = await usableUntil(own.key);
  let merged = own;
  for (const copy of otherCopies) merged = await mergePublicKeys(merged, await readAnyPublicKey(copy));
  const after = await usableUntil(merged.key);
  const cancelled = (merged.validity === "revoked" && own.validity !== "revoked") ||
    own.emails.some((email) => !merged.emails.includes(email)) ||
    [...before].some(([fingerprint, end]) => (after.get(fingerprint) ?? 0) < end);
  return cancelled ? merged : undefined;
}

/** When the primary key and each subkey stop being usable. 0 for one that is revoked or was never valid. */
async function usableUntil(key: openpgp.PublicKey): Promise<Map<string, number>> {
  const ends = new Map([[key.getFingerprint(), Number(await key.getExpirationTime(undefined, fullConfig()) ?? 0)]]);
  for (const subkey of key.subkeys) {
    const end = await isSubkeyRevoked(subkey) ? 0 : Number(await subkey.getExpirationTime(new Date(), fullConfig()) ?? 0);
    ends.set(subkey.getFingerprint(), end);
  }
  return ends;
}

/** Without naming a signature, any valid revocation by the key's owner counts. The typings require one. */
function isSubkeyRevoked(subkey: openpgp.Subkey): Promise<boolean> {
  return subkey.isRevoked(undefined as never, undefined as never, new Date(), fullConfig());
}

/** What a key's owner cancelled in it, short of the whole key, in a form that names nobody. Undefined if nothing. */
export async function findCancellations(armoredKey: string): Promise<{
  fingerprint: string; keyWithoutUsers: string; withdrawnEmails: string[];
} | undefined> {
  const { key, fingerprint, emails } = await readAnyPublicKey(armoredKey);
  const withdrawn = new Set<string>();
  for (const user of key.users) {
    const email = user.userID?.email?.trim().toLowerCase();
    if (email && !emails.includes(email) && await user.isRevoked(undefined as never, undefined as never, new Date(), fullConfig())) {
      withdrawn.add(email);
    }
  }
  const revokedSubkeys = await Promise.all(key.subkeys.map(isSubkeyRevoked));
  if (!withdrawn.size && !revokedSubkeys.includes(true)) return undefined;
  key.users = [];
  return { fingerprint, keyWithoutUsers: key.armor(fullConfig()), withdrawnEmails: [...withdrawn] };
}

/** The proof that a key's owner revoked it, and the saved copy of that key with the proof added, if there is one. */
export interface Revocation {
  fingerprint: string;
  updatedKey?: string;
}

/**
 * Reads a revocation in any of the forms owners publish: a revoked copy of the key, with or
 * without its user IDs, or a separate revocation certificate for one of `savedKeys`. Only
 * the key's own valid signature counts. Returns undefined for everything else.
 */
export async function readRevocation(armored: string, savedKeys: string[] = []): Promise<Revocation | undefined> {
  const saved = await Promise.all(savedKeys.map(async (armoredKey) =>
    withOwnSubkeys(await openpgp.readKey({ armoredKey, config: OPENPGP_CONFIG }))));
  let key: openpgp.Key | undefined;
  try {
    key = await openpgp.readKey({ armoredKey: armored.trim(), config: OPENPGP_CONFIG });
  } catch {
    // A certificate is a bare signature, not a key.
  }
  if (key) {
    if (key.isPrivate() || !await isKeyRevoked(key)) return undefined;
    key = await withOwnSubkeys(key);
    const fingerprint = normalizeFingerprint(key.getFingerprint());
    const match = saved.find((candidate) => normalizeFingerprint(candidate.getFingerprint()) === fingerprint);
    return { fingerprint, updatedKey: match && (await match.update(key, new Date(), fullConfig())).armor(fullConfig()) };
  }
  for (const candidate of saved) {
    try {
      const { publicKey } = await openpgp.revokeKey({
        key: candidate as unknown as openpgp.PrivateKey, revocationCertificate: armored.trim(), date: ANY_DATE, format: "object", config: OPENPGP_CONFIG
      });
      return { fingerprint: normalizeFingerprint(publicKey.getFingerprint()), updatedKey: publicKey.armor(fullConfig()) };
    } catch {
      // Not a certificate, or not for this key.
    }
  }
  return undefined;
}

/** Describes a key whatever its validity, even if its owner has withdrawn every address on it. */
export async function inspectPublicKey(key: openpgp.PublicKey): Promise<ParsedPublicKey> {
  const publicKey = key.isPrivate() ? key.toPublic() : key;
  const validity = await checkValidity(publicKey);
  let primary: Awaited<ReturnType<openpgp.PublicKey["getPrimaryUser"]>> | undefined;
  try {
    primary = await publicKey.getPrimaryUser(undefined, undefined, fullConfig())
      // A key that is no longer usable may have no current user ID. Ignoring dates still
      // finds whose key it was, so it can be shown and replaced.
      .catch((error: unknown) => {
        if (validity === "valid") throw error;
        return publicKey.getPrimaryUser(null as unknown as undefined, undefined, fullConfig());
      });
  } catch {
    // Nobody can be named. Such a key is never usable, but a saved one must stay readable.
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
    validity: primary || validity !== "valid" ? validity : "unusable",
    hasIdentity: primary !== undefined,
    emails: [...new Set(emails)],
    primaryUser: {
      name: primary?.user.userID?.name ?? "",
      email: primary?.user.userID?.email?.toLowerCase() ?? ""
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
