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

export type SignerKind = "own" | "own-previous" | "contact" | "contact-previous";

/** A key whose signature the user has reason to accept, and whom it speaks for. */
export interface TrustedSigner {
  key: openpgp.PublicKey;
  fingerprint: string;
  name: string;
  /** Empty when it was not recorded whom an earlier key was verified for. */
  email: string;
  kind: SignerKind;
  /** Other people the user verified this same key for. Its signature then does not show which of them signed. */
  alsoVerifiedFor?: { name: string; email: string }[];
}

/** The user's own current key and retired keys, for reading mail they sent. */
export function ownSigners(identity: UnlockedIdentity): TrustedSigner[] {
  const { name, email } = identity.publicKey.primaryUser;
  return [
    { key: identity.publicKey.key, fingerprint: identity.publicKey.fingerprint, name, email, kind: "own" },
    ...identity.retiredKeys.map((key): TrustedSigner => ({
      key: key.toPublic(), fingerprint: normalizeFingerprint(key.getFingerprint()), name, email, kind: "own-previous"
    }))
  ];
}

/**
 * A contact's verified current key, plus earlier keys that were verified before being
 * replaced. An unverified or changed current key is left out, but keys verified earlier
 * still vouch for the older mail they signed.
 */
export async function contactSigners(contact: Contact): Promise<TrustedSigner[]> {
  const signers: TrustedSigner[] = [];
  const { name, email } = contact;
  if (isVerifiedContactKey(contact, contact.key.fingerprint)) {
    // An expired key still vouches for mail it signed while it was valid; a revoked one does not.
    const current = await inspectContactKey(contact.key.publicKeyArmored);
    if (current.validity !== "revoked") {
      signers.push({ key: current.key, fingerprint: current.fingerprint, name, email, kind: "contact" });
    }
  }
  for (const change of getPreviouslyVerifiedKeys(contact)) {
    // A key the contact returned to is already covered by the current-key rule above.
    if (change.previousFingerprint === contact.key.fingerprint ||
        signers.some((signer) => signer.fingerprint === change.previousFingerprint)) continue;
    try {
      const previous = await parseRetiredPublicKey(change.previousPublicKeyArmored);
      signers.push({
        key: previous.key, fingerprint: previous.fingerprint, kind: "contact-previous", ...await previousOwner(change)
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

/** Every signer the user currently has reason to accept: themselves and all saved contacts. */
export async function listTrustedSigners(
  contacts: { listReadable(): Promise<{ contacts: Contact[] }> },
  identity: UnlockedIdentity
): Promise<TrustedSigner[]> {
  const signers = ownSigners(identity);
  for (const contact of (await contacts.listReadable()).contacts) {
    for (const signer of await contactSigners(contact)) {
      const existing = signers.find((candidate) => candidate.fingerprint === signer.fingerprint);
      if (!existing) signers.push(signer);
      else if (!existing.kind.startsWith("own") && !signerEmails(existing).includes(signer.email)) {
        existing.alsoVerifiedFor = [...existing.alsoVerifiedFor ?? [], { name: signer.name, email: signer.email }];
      }
    }
  }
  return signers;
}

/** Every address the user verified this key for. */
export function signerEmails(signer: TrustedSigner): string[] {
  return [signer.email, ...(signer.alsoVerifiedFor ?? []).map((person) => person.email)];
}

export function describeSigner(signer: TrustedSigner): string {
  if (signer.alsoVerifiedFor?.length) {
    const people = [signer, ...signer.alsoVerifiedFor].map(({ name, email }) => email ? `${name} <${email}>` : "an address that was not recorded");
    return `Signed with a key you verified for ${people.join(" and for ")}. It does not show which of them signed.`;
  }
  switch (signer.kind) {
    case "own": return "Signed by you.";
    case "own-previous": return "Signed by you with a key you have since replaced.";
    case "contact": return `Signed by ${signer.name} <${signer.email}> (verified contact).`;
    case "contact-previous":
      if (!signer.email) return "Signed with a previous key that you verified before it was replaced. Whose address you verified it for was not recorded.";
      return `Signed by ${signer.name} <${signer.email}> with a previous key that you verified before it was replaced.`;
  }
}
