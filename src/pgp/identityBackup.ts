import * as openpgp from "openpgp";
import { readContactBackup, type ContactBackup } from "../contacts/contactBackup";
import { base64ToArrayBuffer, bytesToBase64, bytesToText, textToBytes } from "../crypto/encoding";
import {
  AES_GCM_IV_LENGTH_BYTES,
  deriveSealingKey,
  IDENTITY_VAULT_MIN_PASSPHRASE_LENGTH,
  IDENTITY_VAULT_PBKDF2_ITERATIONS,
  IdentityVaultUnlockError,
  PBKDF2_SALT_LENGTH_BYTES,
  randomBytes,
  releaseIdentity,
  rotationDetails,
  sealIdentity,
  unlockIdentityVault,
  validatePassphrase,
  validateVault,
  type IdentityVault,
  type UnlockedIdentity
} from "./identityVault";
import { describePublicKey, OPENPGP_CONFIG } from "./keys";

export const IDENTITY_BACKUP_TYPE = "gmail-e2ee-identity-backup";
/** Version 1 held the sealed vault alone, with no contacts. It is now made only from a locked vault. */
export const IDENTITY_BACKUP_VERSION = 2;
/** Checked when creating a backup too, so none is made that cannot be restored. */
export const MAX_BACKUP_LENGTH = 50_000_000;
/** Keeps an imported key, sealed and backed up, well inside the backup limit. */
const MAX_IMPORTED_KEY_LENGTH = 1_000_000;

/**
 * The vault and the contacts are sealed together. Nothing about the contacts can be read or
 * changed without the passphrase, and they cannot be cut out to make the file pass for a
 * version 1 backup, because the vault cannot be reached separately either.
 */
export interface IdentityBackup {
  type: typeof IDENTITY_BACKUP_TYPE;
  version: typeof IDENTITY_BACKUP_VERSION;
  kdf: { name: "PBKDF2"; hash: "SHA-256"; iterations: typeof IDENTITY_VAULT_PBKDF2_ITERATIONS; salt: string };
  wrapping: { name: "AES-GCM"; keyLength: 256 };
  iv: string;
  /** Base64 of the encrypted BackupContent. */
  sealed: string;
}

interface BackupContent {
  exportedAt: string;
  vault: IdentityVault;
  contacts: ContactBackup;
}

export interface RestoredBackup {
  vault: IdentityVault;
  identity: UnlockedIdentity;
  /** As found in the backup, for readContactBackup to check. Undefined for a version 1 backup, which has none. */
  contacts: unknown;
  /** When the backup was made. Undefined for a version 1 backup, whose date is not protected. */
  exportedAt?: string;
}

export class IdentityBackupError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "IdentityBackupError";
  }
}

/**
 * Seals the vault and the contacts under the vault's own passphrase, which must open the
 * vault first, so a mistyped one cannot produce a backup that nobody can open. The finished
 * file is opened and read like in a restore, so a backup is never reported that would fail then.
 */
export async function createIdentityBackup(candidate: unknown, passphrase: string, contacts: ContactBackup): Promise<string> {
  releaseIdentity(await unlockIdentityVault(candidate, passphrase));
  const content: BackupContent = { exportedAt: new Date().toISOString(), vault: validateVault(candidate), contacts };
  const bytes = textToBytes(JSON.stringify(content));
  // Base64 makes it a third longer, so this much cannot fit. Refused before the slow work of sealing it.
  if (bytes.length * 4 / 3 > MAX_BACKUP_LENGTH) throw tooLarge();
  const salt = randomBytes(PBKDF2_SALT_LENGTH_BYTES);
  const iv = randomBytes(AES_GCM_IV_LENGTH_BYTES);
  const sealed = await crypto.subtle.encrypt(
    backupParameters(iv), await deriveSealingKey(passphrase, salt), bytes
  );
  const backup: IdentityBackup = {
    type: IDENTITY_BACKUP_TYPE,
    version: IDENTITY_BACKUP_VERSION,
    kdf: { name: "PBKDF2", hash: "SHA-256", iterations: IDENTITY_VAULT_PBKDF2_ITERATIONS, salt: bytesToBase64(salt) },
    wrapping: { name: "AES-GCM", keyLength: 256 },
    iv: bytesToBase64(iv),
    sealed: bytesToBase64(sealed)
  };
  const text = JSON.stringify(backup, null, 2);
  if (text.length > MAX_BACKUP_LENGTH) throw tooLarge();
  await assertRestorable(text, passphrase, content);
  return text;
}

/**
 * Keeps a vault whose passphrase is not known, for before recovery replaces it. Sealing it
 * again would need that passphrase, so this is a version 1 backup: the vault as it is, whose
 * public key can be read by anyone. It opens with the vault's own passphrase, if it turns up.
 */
export function createLockedVaultBackup(candidate: unknown): string {
  return JSON.stringify({ type: IDENTITY_BACKUP_TYPE, version: 1, exportedAt: new Date().toISOString(), vault: validateVault(candidate) }, null, 2);
}

const tooLarge = () => new IdentityBackupError("Your identity and contacts are too large to back up.");

async function assertRestorable(text: string, passphrase: string, { vault, contacts }: BackupContent): Promise<void> {
  try {
    const restored = await restoreIdentityBackup(text, passphrase);
    releaseIdentity(restored.identity);
    const read = await readContactBackup(restored.contacts);
    if (restored.vault.fingerprint === vault.fingerprint && !read.unreadable && read.contacts.length === contacts.contacts.length) return;
  } catch {
    // Whatever the reason, the file is of no use.
  }
  throw new IdentityBackupError("The backup did not pass its check, so it was not saved. Try again.");
}

/**
 * Opens a backup with its passphrase before anything is saved, so a damaged file or a
 * wrong passphrase can never replace a working vault. The vault is returned as stored.
 */
export async function restoreIdentityBackup(text: string, passphrase: string): Promise<RestoredBackup> {
  if (text.length > MAX_BACKUP_LENGTH) throw new IdentityBackupError("This file is too large to be an identity backup.");
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    throw new IdentityBackupError("This file is not an identity backup.");
  }
  if (!isRecord(parsed) || parsed.type !== IDENTITY_BACKUP_TYPE) {
    throw new IdentityBackupError("This file is not an identity backup.");
  }
  if (parsed.version !== 1 && parsed.version !== IDENTITY_BACKUP_VERSION) {
    throw new IdentityBackupError("This backup was made by a newer version and cannot be restored here.");
  }
  const content = parsed.version === 1 ? { vault: parsed.vault } : await openBackup(parsed, passphrase);
  let vault: IdentityVault;
  try {
    vault = validateVault(content.vault);
  } catch {
    throw new IdentityBackupError("This backup is damaged or incomplete.");
  }
  // unlockIdentityVault reports a wrong passphrase and a tampered vault identically.
  const identity = await unlockIdentityVault(vault, passphrase);
  return {
    // Stored from the parsed key, so nothing else in the file's key text is carried over.
    vault: { ...vault, publicKeyArmored: identity.publicKey.armoredKey }, identity,
    contacts: content.contacts,
    ...(content.exportedAt ? { exportedAt: content.exportedAt } : {})
  };
}

/** Decrypts a version 2 backup. A wrong passphrase and a changed file fail identically. */
async function openBackup(
  { kdf, wrapping, iv, sealed }: Record<string, unknown>,
  passphrase: string
): Promise<{ vault: unknown; contacts?: unknown; exportedAt?: string }> {
  let salt: ArrayBuffer;
  let ivBytes: ArrayBuffer;
  let ciphertext: ArrayBuffer;
  try {
    if (!isRecord(kdf) || kdf.name !== "PBKDF2" || kdf.hash !== "SHA-256" ||
        kdf.iterations !== IDENTITY_VAULT_PBKDF2_ITERATIONS || typeof kdf.salt !== "string" ||
        !isRecord(wrapping) || wrapping.name !== "AES-GCM" || wrapping.keyLength !== 256 ||
        typeof iv !== "string" || typeof sealed !== "string") throw new Error("Unsupported backup format.");
    [salt, ivBytes, ciphertext] = [kdf.salt, iv, sealed].map(base64ToArrayBuffer);
    if (salt.byteLength !== PBKDF2_SALT_LENGTH_BYTES || ivBytes.byteLength !== AES_GCM_IV_LENGTH_BYTES) {
      throw new Error("Backup binary fields have invalid lengths.");
    }
  } catch {
    throw new IdentityBackupError("This backup is damaged or incomplete.");
  }
  let plaintext: ArrayBuffer;
  try {
    validatePassphrase(passphrase);
    plaintext = await crypto.subtle.decrypt(
      backupParameters(new Uint8Array(ivBytes)), await deriveSealingKey(passphrase, new Uint8Array(salt)), ciphertext
    );
  } catch {
    throw new IdentityVaultUnlockError();
  }
  const content: unknown = JSON.parse(bytesToText(plaintext));
  if (!isRecord(content) || !isRecord(content.contacts) ||
      typeof content.exportedAt !== "string" || Number.isNaN(Date.parse(content.exportedAt))) {
    throw new IdentityBackupError("This backup is damaged or incomplete.");
  }
  return { vault: content.vault, contacts: content.contacts, exportedAt: content.exportedAt };
}

function backupParameters(iv: Uint8Array<ArrayBuffer>): AesGcmParams {
  return { name: "AES-GCM", iv, additionalData: textToBytes(`${IDENTITY_BACKUP_TYPE}\nversion:${IDENTITY_BACKUP_VERSION}`) };
}

/**
 * Brings an existing OpenPGP private key (for example from `gpg --export-secret-keys
 * --armor`) into a new vault. Only v4 keys with valid signing and encryption keys are
 * accepted, matching what this app generates.
 */
export async function importPrivateKey(
  armoredKey: string,
  keyPassphrase: string,
  vaultPassphrase: string
): Promise<{ vault: IdentityVault; identity: UnlockedIdentity }> {
  if (armoredKey.length > MAX_IMPORTED_KEY_LENGTH) throw new IdentityBackupError("This private key is too large to import.");
  let keys: openpgp.PrivateKey[];
  try {
    keys = await openpgp.readPrivateKeys({ armoredKeys: armoredKey.trim(), config: OPENPGP_CONFIG });
  } catch {
    throw new IdentityBackupError("Enter a valid armored OpenPGP private key.");
  }
  // Only the first block of the text is read, and one block can hold several keys. Keeping
  // one and dropping the rest would lose the mail of the others without a word.
  if (keys.length > 1 || armoredKey.split("-----BEGIN PGP PRIVATE KEY BLOCK-----").length > 2) {
    throw new IdentityBackupError("This text holds more than one private key. Export and import the one you want to use here.");
  }
  let [privateKey] = keys;
  if (privateKey.keyPacket.version !== 4) {
    throw new IdentityBackupError("Only version 4 OpenPGP keys are supported.");
  }
  if (!privateKey.isDecrypted()) {
    try {
      privateKey = await openpgp.decryptKey({ privateKey, passphrase: keyPassphrase, config: OPENPGP_CONFIG });
    } catch {
      throw new IdentityBackupError("The key's own passphrase is wrong, or the key is damaged.");
    }
  }
  // Keys exported without their secret parts (GnuPG "stub" keys) cannot sign or decrypt.
  if (privateKey.getKeys().some((key) => !key.isDecrypted())) {
    throw new IdentityBackupError("This key is missing some of its secret parts and cannot be used here.");
  }
  let publicKey: Awaited<ReturnType<typeof describePublicKey>>;
  try {
    publicKey = await describePublicKey(privateKey.toPublic());
  } catch (error) {
    throw new IdentityBackupError(error instanceof Error ? error.message : "This key cannot be used.");
  }
  if (!publicKey.primaryUser.email) {
    throw new IdentityBackupError("This key has no email address in its primary user ID.");
  }
  try {
    rotationDetails(publicKey.primaryUser);
  } catch {
    // Better refused now than discovered when the key has to be rotated.
    throw new IdentityBackupError("The email address in this key's primary user ID cannot be used here.");
  }
  const identity: UnlockedIdentity = { privateKey, publicKey, retiredKeys: [] };
  return { vault: await sealIdentity(identity, vaultPassphrase), identity };
}

/**
 * Exports the current key for other OpenPGP software, protected by OpenPGP's own
 * passphrase scheme. Retired keys are not included. The result opens with
 * `gpg --import` and the given passphrase.
 */
export async function exportPrivateKey(identity: UnlockedIdentity, exportPassphrase: string): Promise<string> {
  if (exportPassphrase.length < IDENTITY_VAULT_MIN_PASSPHRASE_LENGTH) {
    throw new IdentityBackupError(
      `Export passphrase must contain at least ${IDENTITY_VAULT_MIN_PASSPHRASE_LENGTH} characters.`
    );
  }
  // encryptKey works on a clone, so the unlocked identity stays usable. Each call draws
  // a fresh random salt and IV, so retrying until GnuPG can read the result is cheap.
  for (let attempt = 0; attempt < MAX_EXPORT_ATTEMPTS; attempt += 1) {
    const locked = await openpgp.encryptKey({
      privateKey: identity.privateKey, passphrase: exportPassphrase, config: OPENPGP_CONFIG
    });
    if (locked.getKeys().every((key) => isReadableByGnuPg(key.keyPacket))) return locked.armor();
  }
  throw new IdentityBackupError("Unable to export the private key. Try again.");
}

/** About one export in ten needs a retry, so this many failures in a row will not happen by chance. */
const MAX_EXPORT_ATTEMPTS = 40;

/**
 * Works around one GnuPG quirk. After `gpg --batch --import`, GnuPG 2.4.8 (libgcrypt
 * 1.12.0) was seen to reject a key with "Bad passphrase" whenever its salt looked like
 * text by libgcrypt's rule below (9 of 9 such keys failed, 30 of 30 others worked, all
 * else equal). Only values that look binary are exported. The salt and IV are public,
 * so excluding the few text-like values costs nothing. This does not make export to
 * that GnuPG build reliable; see the known issue in the README.
 */
function isReadableByGnuPg(packet: unknown): boolean {
  const { iv, s2k } = packet as { iv?: Uint8Array | null; s2k?: { salt?: Uint8Array | null } | null };
  return [iv, s2k?.salt].every((value) => !value || !looksLikeText(value));
}

/** Mirrors libgcrypt's choice between quoted text and hex when printing an S-expression. */
function looksLikeText(data: Uint8Array): boolean {
  if (data.length === 0 || data[0] === 0 || data[0] >= 0x80) return false;
  const textControls = [0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d];
  return data.every((byte) => !(byte < 0x20 || (byte >= 0x7f && byte <= 0xa0)) || textControls.includes(byte));
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}
