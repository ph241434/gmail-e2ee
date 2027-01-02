import type * as openpgp from "openpgp";
import type { UnlockedIdentity } from "../pgp/identityVault";
import { normalizeFingerprint, parseRetiredPublicKey } from "../pgp/keys";
import {
  getPreviouslyVerifiedKeys,
  inspectContactKey,
  isVerifiedContactKey,
  type Contact,
  type ContactKeyChange
} from "./contact";
import type { ContactSnapshots } from "./recipients";

/** "session" is a key that belongs to no saved contact and was verified for this session only. */
export type SignerKind = "own" | "own-previous" | "contact" | "contact-previous" | "session";

/**
 * A key the user has or had reason to accept, and whom it speaks for. The "previous" kinds
 * have been replaced: they vouch only for messages recorded before that, see readMessage.ts.
 */
export interface TrustedSigner {
  key: openpgp.PublicKey;
  fingerprint: string;
  name: string;
  /** Empty when it was not recorded whom an earlier key was verified for. */
  email: string;
  kind: SignerKind;
  /** The saved contact this comes from, and when the user verified the key for them. Absent for the user's own keys. */
  contactId?: string;
  verifiedAt?: string;
}

/** True for a key that has not been replaced. It may still have expired, which decryptMessage checks. */
export function isCurrentSigner({ kind }: TrustedSigner): boolean {
  return kind !== "own-previous" && kind !== "contact-previous";
}

/** True when both are the same key, vouched for by the same decision. */
export function isSameSigner(left: TrustedSigner, right: TrustedSigner): boolean {
  return left.kind === right.kind && left.fingerprint === right.fingerprint && left.email === right.email &&
    left.contactId === right.contactId && left.verifiedAt === right.verifiedAt;
}

/** The user's own current key and retired keys, for reading mail they sent. Retired ones count as replaced. */
export function ownSigners(identity: UnlockedIdentity): TrustedSigner[] {
  const { name, email } = identity.publicKey.primaryUser;
  return [
    { key: identity.publicKey.key, fingerprint: identity.publicKey.fingerprint, name, email, kind: "own" },
    ...identity.retiredKeys.map((key): TrustedSigner => ({
      key: key.toPublic(), fingerprint: normalizeFingerprint(key.getFingerprint()), name, email, kind: "own-previous"
    }))
  ];
}

/** The user's own keys, without any that is recorded as revoked. */
export async function trustedOwnSigners(contacts: Pick<ContactSnapshots, "snapshot">, identity: UnlockedIdentity): Promise<TrustedSigner[]> {
  const { revoked } = await contacts.snapshot();
  return ownSigners(identity).filter(({ fingerprint }) => !revoked.has(fingerprint));
}

/**
 * A contact's verified current key, plus earlier keys that were verified before being
 * replaced. An unverified or changed current key is left out, and so is an earlier key that
 * was never verified, was revoked, or whose verification was withdrawn.
 */
export async function contactSigners(contact: Contact): Promise<TrustedSigner[]> {
  const signers: TrustedSigner[] = [];
  const { name, email } = contact;
  if (isVerifiedContactKey(contact, contact.key.fingerprint)) {
    // An expired key still vouches for mail already on record, see readMessage.ts; a revoked one for none.
    const current = await inspectContactKey(contact.key.publicKeyArmored);
    if (current.validity !== "revoked") {
      signers.push({
        key: current.key, fingerprint: current.fingerprint, name, email, kind: "contact",
        contactId: contact.id, verifiedAt: contact.key.verifiedAt!
      });
    }
  }
  for (const change of getPreviouslyVerifiedKeys(contact)) {
    // A key the contact returned to is already covered by the current-key rule above.
    if (change.previousFingerprint === contact.key.fingerprint ||
        signers.some((signer) => signer.fingerprint === change.previousFingerprint)) continue;
    try {
      const previous = await parseRetiredPublicKey(change.previousPublicKeyArmored);
      signers.push({
        key: previous.key, fingerprint: previous.fingerprint, kind: "contact-previous", ...await previousOwner(change),
        contactId: contact.id, verifiedAt: change.previousVerifiedAt!
      });
    } catch {
      // One unreadable old key vouches for nothing, but must not stop mail from anyone else.
    }
  }
  return signers;
}

/**
 * Whom a replaced key speaks for: the name and address it was saved under, not whatever
 * the contact says today. Entries saved before that was recorded name the key's address only
 * if it has exactly one; with several, nothing shows which of them the user verified.
 */
async function previousOwner(change: ContactKeyChange): Promise<{ name: string; email: string }> {
  if (change.previousName && change.previousEmail) return { name: change.previousName, email: change.previousEmail };
  const { emails, primaryUser } = await inspectContactKey(change.previousPublicKeyArmored);
  return emails.length === 1 && emails[0] === primaryUser.email
    ? { name: primaryUser.name || primaryUser.email, email: primaryUser.email }
    : { name: "", email: "" };
}

/** Every key the user has reason to accept something from: their own and all saved contacts'. One key can be listed for several people. */
export async function listTrustedSigners(
  contacts: { listReadable(): Promise<{ contacts: Contact[] }> } & ContactSnapshots,
  identity: UnlockedIdentity
): Promise<TrustedSigner[]> {
  const saved = await Promise.all((await contacts.listReadable()).contacts.map(contactSigners));
  return [...await trustedOwnSigners(contacts, identity), ...saved.flat()];
}

/** Whom a signer is, for a sentence. */
export function describePerson({ name, email }: Pick<TrustedSigner, "name" | "email">): string {
  return email ? `${name} <${email}>` : "a contact whose address was not recorded";
}

export function describeSigner(signer: TrustedSigner): string {
  switch (signer.kind) {
    case "own": return "Signed by you.";
    case "own-previous": return "Signed by you with a previous key that you have since replaced.";
    case "contact": return `Signed by ${describePerson(signer)} (verified contact).`;
    case "contact-previous": return `Signed by ${describePerson(signer)} with a previous key that has since been replaced.`;
    case "session": return "Signature verified.";
  }
}
