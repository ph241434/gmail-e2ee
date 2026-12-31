import { randomBytes, releaseIdentity, sealIdentity, unlockIdentityVault, validateVault, type IdentityVault, type UnlockedIdentity } from "./identityVault";

export const RECOVERY_COPY_TYPE = "gmail-e2ee-recovery-copy";
export const RECOVERY_COPY_VERSION = 1;
export const MAX_RECOVERY_FILE_LENGTH = 50_000_000;

/** Without I, L, O and U, which are easily misread. Each character stands for five bits. */
const CODE_ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";
const RANDOM_CHARACTERS = 30;
const CHECK_CHARACTERS = 2;
const CODE_LENGTH = RANDOM_CHARACTERS + CHECK_CHARACTERS;
/** The largest prime that fits in two characters, so one wrong character or two swapped neighbours always show. */
const CHECK_MODULUS = 1_021;

/**
 * A second sealed copy of an identity. It is an ordinary vault, sealed by the same routine,
 * with the recovery code in place of the passphrase.
 */
export interface RecoveryCopy {
  type: typeof RECOVERY_COPY_TYPE;
  version: typeof RECOVERY_COPY_VERSION;
  /** Shown to the owner only. Like the rest of the file outside the vault, it is not protected. */
  createdAt: string;
  vault: IdentityVault;
}

/** How a saved copy relates to the saved vault. "foreign" means that it holds another identity. */
export type RecoveryState = "off" | "current" | "outdated" | "foreign";

export class RecoveryError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "RecoveryError";
  }
}

export class RecoveryCodeError extends RecoveryError {
  constructor(message = "This recovery code does not open the recovery copy.") {
    super(message);
    this.name = "RecoveryCodeError";
  }
}

/** 150 random bits and two check characters, without separators. */
export function createRecoveryCode(): string {
  // 256 is a multiple of 32, so every character is equally likely.
  const values = Array.from(randomBytes(RANDOM_CHARACTERS), (byte) => byte & 31);
  return [...values, ...checkValues(values)].map((value) => CODE_ALPHABET[value]).join("");
}

/** In groups of four, for writing down. */
export function formatRecoveryCode(code: string): string {
  return code.match(/.{1,4}/g)!.join("-");
}

/** Reads a typed code whatever its capitals, spaces and dashes. Throws a RecoveryCodeError if it cannot be a code. */
export function parseRecoveryCode(typed: string): string {
  const code = typed.toUpperCase().replace(/[\s\p{Pd}]/gu, "").replace(/O/g, "0").replace(/[IL]/g, "1");
  if (code.length !== CODE_LENGTH) {
    throw new RecoveryCodeError(`A recovery code has ${CODE_LENGTH} letters and digits. This one has ${code.length}.`);
  }
  const values = Array.from(code, (character) => CODE_ALPHABET.indexOf(character));
  const check = checkValues(values.slice(0, RANDOM_CHARACTERS));
  if (values.includes(-1) || check.some((value, index) => value !== values[RANDOM_CHARACTERS + index])) {
    throw new RecoveryCodeError("There is a typing mistake in this recovery code. Compare it with your paper.");
  }
  return code;
}

function checkValues(values: number[]): number[] {
  const sum = values.reduce((total, value) => (total * 32 + value) % CHECK_MODULUS, 0);
  return [sum >> 5, sum & 31];
}

/** Seals an unlocked identity, retired keys included, under a code from createRecoveryCode or parseRecoveryCode. */
export async function sealRecoveryCopy(identity: UnlockedIdentity, code: string): Promise<RecoveryCopy> {
  return {
    type: RECOVERY_COPY_TYPE,
    version: RECOVERY_COPY_VERSION,
    createdAt: new Date().toISOString(),
    vault: await sealIdentity(identity, code)
  };
}

/** Makes a new code and the copy it opens. The vault's passphrase is needed, so an unlocked screen is not enough. */
export async function createRecoveryCopy(vault: unknown, passphrase: string): Promise<{ code: string; copy: RecoveryCopy }> {
  const identity = await unlockIdentityVault(vault, passphrase);
  try {
    const code = createRecoveryCode();
    return { code, copy: await sealRecoveryCopy(identity, code) };
  } finally {
    releaseIdentity(identity);
  }
}

/** Opens a copy with a parsed code. A wrong code and a damaged copy fail identically. */
export async function openRecoveryCopy(copy: RecoveryCopy, code: string): Promise<UnlockedIdentity> {
  try {
    return await unlockIdentityVault(copy.vault, code);
  } catch {
    throw new RecoveryCodeError();
  }
}

/** Checks the shape of stored or loaded data and keeps only known fields. It does not prove that the copy opens. */
export function validateRecoveryCopy(candidate: unknown): RecoveryCopy {
  if (typeof candidate !== "object" || candidate === null) throw new RecoveryError("This is not a recovery file.");
  const { type, version, createdAt, vault } = candidate as Record<string, unknown>;
  if (type !== RECOVERY_COPY_TYPE) throw new RecoveryError("This is not a recovery file.");
  if (version !== RECOVERY_COPY_VERSION) throw new RecoveryError("This recovery file was made by a newer version and cannot be used here.");
  try {
    if (typeof createdAt !== "string" || Number.isNaN(Date.parse(createdAt))) throw new Error("No date.");
    return { type, version, createdAt, vault: validateVault(vault) };
  } catch {
    throw new RecoveryError("This recovery file is damaged or incomplete.");
  }
}

export function readRecoveryFile(text: string): RecoveryCopy {
  if (text.length > MAX_RECOVERY_FILE_LENGTH) throw new RecoveryError("This is not a recovery file.");
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    throw new RecoveryError("This is not a recovery file.");
  }
  return validateRecoveryCopy(parsed);
}

/** Read from the public details that both store, so neither the code nor the passphrase is needed. */
export function getRecoveryState(copy: unknown, vault: unknown): RecoveryState {
  if (copy === undefined || vault === undefined) return "off";
  const saved = (copy as Partial<RecoveryCopy> | null)?.vault;
  if (!isSameOwner(saved, vault)) return "foreign";
  const [ours, theirs] = [describeKeys(saved), describeKeys(vault)];
  return ours.text === theirs.text && ours.fingerprints.join() === theirs.fingerprints.join() ? "current" : "outdated";
}

/** Fingerprints of keys that only the vault holds, and that replacing it with the copy would lose. */
export function keysMissingFromCopy(copy: RecoveryCopy, vault: unknown): string[] {
  const held = describeKeys(copy.vault).fingerprints;
  return describeKeys(vault).fingerprints.filter((fingerprint) => !held.includes(fingerprint));
}

/** True when either of two vaults holds the other's current key, as before and after a rotation. */
export function isSameOwner(left: unknown, right: unknown): boolean {
  const [one, other] = [describeKeys(left).fingerprints, describeKeys(right).fingerprints];
  return one.length > 0 && other.length > 0 && (one.includes(other[0]) || other.includes(one[0]));
}

/** Never throws, because a damaged vault is one of the things recovery is for. */
function describeKeys(vault: unknown): { fingerprints: string[]; text: unknown } {
  const { fingerprint, retiredFingerprints, publicKeyArmored } = (vault ?? {}) as Partial<IdentityVault>;
  return {
    fingerprints: [fingerprint, ...(Array.isArray(retiredFingerprints) ? retiredFingerprints : [])]
      .filter((value): value is string => typeof value === "string"),
    text: publicKeyArmored
  };
}
