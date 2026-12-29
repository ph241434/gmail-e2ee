// What is remembered of a public key once no contact holds it any more, so that an older copy of
// the key cannot undo what its owner has cancelled. Fully revoked keys are remembered separately,
// by fingerprint alone.
import { bytesToHex } from "../crypto/encoding";
import { findCancellations, isOpenPgpFingerprint, readAnyPublicKey } from "../pgp/keys";

export interface KeyWithdrawal {
  fingerprint: string;
  /** The key without its names and addresses. Its revoked subkeys carry the owner's proof. */
  publicKeyArmored: string;
  /** Addresses the owner withdrew from the key, as hashes, because the contact itself was deleted. */
  addresses: string[];
}

/** What the owners of these keys have cancelled, for keys where there is anything. Unreadable keys are skipped. */
export async function collectWithdrawals(armoredKeys: Iterable<string>): Promise<KeyWithdrawal[]> {
  const withdrawals: KeyWithdrawal[] = [];
  for (const armoredKey of new Set(armoredKeys)) {
    const found = await findCancellations(armoredKey).catch(() => undefined);
    if (!found) continue;
    const { fingerprint, keyWithoutUsers, withdrawnEmails } = found;
    withdrawals.push({
      fingerprint, publicKeyArmored: keyWithoutUsers,
      addresses: await Promise.all(withdrawnEmails.map((email) => hashAddress(fingerprint, email)))
    });
  }
  return withdrawals;
}

export async function isAddressWithdrawn(withdrawals: KeyWithdrawal[], fingerprint: string, email: string): Promise<boolean> {
  const known = withdrawals.filter((withdrawal) => withdrawal.fingerprint === fingerprint && withdrawal.addresses.length);
  if (!known.length) return false;
  const hash = await hashAddress(fingerprint, email);
  return known.some(({ addresses }) => addresses.includes(hash));
}

/** Checks a saved or restored record. Returns undefined for one that cannot be used. */
export async function parseWithdrawal(candidate: unknown): Promise<KeyWithdrawal | undefined> {
  const { fingerprint, publicKeyArmored, addresses } = (candidate ?? {}) as Partial<Record<keyof KeyWithdrawal, unknown>>;
  if (typeof fingerprint !== "string" || !isOpenPgpFingerprint(fingerprint) || typeof publicKeyArmored !== "string" ||
      !Array.isArray(addresses) || !addresses.every((value) => typeof value === "string" && /^[0-9a-f]{64}$/.test(value))) return undefined;
  const key = await readAnyPublicKey(publicKeyArmored).catch(() => undefined);
  return key?.fingerprint === fingerprint ? { fingerprint, publicKeyArmored, addresses: [...addresses as string[]] } : undefined;
}

/** The same for equal records, so that saving one again changes nothing. */
export function describeWithdrawal({ fingerprint, publicKeyArmored, addresses }: KeyWithdrawal): Promise<string> {
  return sha256([fingerprint, publicKeyArmored, ...addresses].join("\n"));
}

function hashAddress(fingerprint: string, email: string): Promise<string> {
  return sha256(`${fingerprint}\n${email}`);
}

async function sha256(text: string): Promise<string> {
  return bytesToHex(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text)));
}
