import { getDecryptionKeys, type UnlockedIdentity } from "../pgp/identityVault";
import { normalizeFingerprint, parseRetiredPublicKey } from "../pgp/keys";
import { decryptMessage, getMessageDigest, MessageDecryptionError } from "../pgp/message";
import type { VerifiedMessage } from "../storage/contactStorage";
import type { Contact } from "./contact";
import { describePerson, describeSigner, isCurrentSigner, ownSigners, type TrustedSigner } from "./signers";

// The trust policy for reading. A message signed with a key in use now is accepted. One signed
// only with a replaced key is refused, because whoever got hold of that key can still sign with
// it, and can date the message as they like. The same goes for a key that has expired, and for a
// subkey its owner has stopped using. The one exception is a message this browser recorded as
// verified while the key was still in use: those exact bytes cannot be new.

/** The slice of ContactStore this module needs. */
export interface MessageHistory {
  listReadable(): Promise<{ contacts: Contact[] }>;
  rememberVerifiedMessage(message: VerifiedMessage): Promise<boolean>;
  isVerifiedMessage(message: VerifiedMessage): Promise<boolean>;
  isRevoked(fingerprint: string): Promise<boolean>;
}

export interface ReadMessage {
  text: string;
  signerFingerprint: string;
  /** False for an earlier message that only the local record vouches for. Never show that as verified now. */
  current: boolean;
  /** Everyone this signature is accepted from. More than one if they share the key. */
  signers: TrustedSigner[];
  description: string;
}

interface ReadOptions {
  armored: string;
  identity: UnlockedIdentity;
  signers: TrustedSigner[];
  history: MessageHistory;
  /** False for an identity that is not saved, which must leave nothing behind. */
  remember: boolean;
}

export async function readMessage({ armored, identity, signers, history, remember }: ReadOptions): Promise<ReadMessage> {
  const current = signers.filter(isCurrentSigner);
  const replaced = signers.filter((signer) => !isCurrentSigner(signer));
  const digest = await getMessageDigest(armored);
  const readers = [identity.publicKey.fingerprint, ...identity.retiredKeys.map((key) => normalizeFingerprint(key.getFingerprint()))];
  const recordFor = (signer: TrustedSigner, reader: string): VerifiedMessage => ({
    digest, reader, signerFingerprint: signer.fingerprint, contactId: signer.contactId ?? "", verifiedAt: signer.verifiedAt ?? ""
  });
  /** Those of the key's present and previous owners for whom this exact message is on record. */
  const recorded = async (fingerprint: string): Promise<TrustedSigner[]> => {
    const found: TrustedSigner[] = [];
    for (const signer of signers.filter((candidate) => candidate.fingerprint === fingerprint)) {
      for (const reader of readers) {
        // A record that cannot be read is no record.
        if (await history.isVerifiedMessage(recordFor(signer, reader)).catch(() => false)) {
          found.push(signer);
          break;
        }
      }
    }
    return found;
  };

  let decrypted;
  try {
    decrypted = await decryptMessage(armored, getDecryptionKeys(identity), current.map((signer) => signer.key), {
      keys: replaced.map((signer) => signer.key),
      isKnown: async (fingerprint) => (await recorded(fingerprint)).length > 0
    });
  } catch (error) {
    throw await explainOldKey(error, signers, history, identity);
  }

  const { text, signerFingerprint } = decrypted;
  const isSigner = (signer: TrustedSigner) => signer.fingerprint === signerFingerprint;
  const now = decrypted.current ? current.filter(isSigner) : [];
  const own = now.find((signer) => signer.kind === "own");
  if (own) now.splice(0, now.length, own);
  if (remember) {
    for (const signer of now.filter(({ kind }) => kind !== "session")) {
      // Without the record this message is refused once the key is replaced, which is safe.
      await history.rememberVerifiedMessage(recordFor(signer, readers[0])).catch(() => false);
    }
  }
  const before = own ? [] : (await recorded(signerFingerprint)).filter((signer) => !now.includes(signer));
  const accepted = [...now, ...before];
  const others = own || !now.length ? [] : replaced.filter((signer) => isSigner(signer) && !before.includes(signer));
  return { text, signerFingerprint, current: now.length > 0, signers: accepted, description: describe(accepted, others, now.length > 0) };
}

/**
 * Records a message the user has just written, so their own copy stays readable after they
 * replace their key even if they never open it before then.
 */
export async function rememberSentMessage(
  history: Pick<MessageHistory, "rememberVerifiedMessage">, armored: string, identity: UnlockedIdentity
): Promise<void> {
  const { fingerprint } = identity.publicKey;
  try {
    await history.rememberVerifiedMessage({
      digest: await getMessageDigest(armored), reader: fingerprint, signerFingerprint: fingerprint, contactId: "", verifiedAt: ""
    });
  } catch {
    // Sending does not depend on it.
  }
}

/** Finds whether a key was replaced by any saved contact, whether or not it was ever verified. */
export async function findReplacedKeyOwners(
  history: Pick<MessageHistory, "listReadable">, matches: (fingerprint: string, keyIds: () => Promise<string[]>) => boolean | Promise<boolean>
): Promise<{ name: string; email: string }[]> {
  const owners: { name: string; email: string }[] = [];
  for (const contact of (await history.listReadable()).contacts) {
    for (const change of contact.key.changes) {
      if (change.previousFingerprint === contact.key.fingerprint) continue;
      const keyIds = async () => (await parseRetiredPublicKey(change.previousPublicKeyArmored)).key.getKeyIDs()
        .map((id) => id.toHex().toUpperCase());
      if (!await matches(change.previousFingerprint, keyIds)) continue;
      const owner = { name: change.previousName ?? "", email: change.previousName ? change.previousEmail ?? "" : "" };
      if (!owners.some(({ email }) => email === owner.email)) owners.push(owner);
    }
  }
  return owners;
}

/** Turns a refusal that involves a key no longer in use into a warning that says whose it was and what to do. */
async function explainOldKey(
  error: unknown, signers: TrustedSigner[], history: MessageHistory, identity: UnlockedIdentity
): Promise<unknown> {
  if (!(error instanceof MessageDecryptionError)) return error;
  const { reason, signerKeyIds } = error;
  const named = signers.filter(({ key }) => key.getKeyIDs().some((id) => signerKeyIds.includes(id.toHex().toUpperCase())));
  let owners: { name: string; email: string }[] = [];
  if (reason === "outdated-key") {
    const holders = named.filter(isCurrentSigner);
    const own = holders.some(({ kind }) => kind === "own");
    const people = holders.filter(({ kind }) => kind !== "session").map(describePerson).join(" and ") || "this sender";
    return new MessageDecryptionError(
      `Security warning: this message is signed with a key of ${own ? "yours" : people} that is no longer valid: it has expired or was withdrawn. ` +
      "This browser has no record of verifying the message before then. Someone else may have that key now, so the message is not shown. " +
      "The date on a message proves nothing. " + (own
        ? "If you wrote it, send it again, signed with a key that is valid now."
        : "Ask for their updated public key and load it. If the message is still not shown then, ask for it to be sent again."), reason, signerKeyIds);
  }
  if (reason === "replaced-key") {
    const signed = named.filter((signer) => !isCurrentSigner(signer));
    if (signed.some(({ kind }) => kind === "own-previous")) {
      return new MessageDecryptionError(
        "Security warning: this message is signed with an earlier key of yours, and this browser has no record of it from before you replaced that key. " +
        "Someone else may have that key now, so the message is not shown. The date on a message proves nothing. " +
        "If you wrote it, send it again so that it is signed with your current key.", reason, signerKeyIds);
    }
    owners = signed;
  } else if (reason === "unknown-signer") {
    // The user's own revoked key is not among the signers. Advising to verify it would be wrong too.
    for (const { key, fingerprint, kind } of ownSigners(identity)) {
      if (!key.getKeyIDs().some((id) => signerKeyIds.includes(id.toHex().toUpperCase()))) continue;
      if (!await history.isRevoked(fingerprint).catch(() => false)) continue;
      return new MessageDecryptionError(
        "Security warning: this message is signed with a key of yours that was revoked. Someone else may have that key, so the message is not shown. " +
        (kind === "own"
          ? "Rotate your key in the key manager. If you wrote the message, send it again afterwards."
          : "If you wrote the message, send it again so that it is signed with your current key."),
        kind === "own" ? "outdated-key" : "replaced-key", signerKeyIds);
    }
    // A replaced key that was never verified, or no longer is. Advising to verify it would be wrong.
    owners = await findReplacedKeyOwners(history, async (_fingerprint, keyIds) =>
      (await keyIds()).some((id) => signerKeyIds.includes(id))).catch(() => []);
    if (!owners.length) return error;
  } else {
    return error;
  }
  const people = owners.map(describePerson).join(" and ");
  return new MessageDecryptionError(
    `Security warning: this message is signed with a key that ${people} has replaced, and this browser has no record of verifying it before then. ` +
    "Someone else may have that key now, so the message is not shown. The date on a message proves nothing. " +
    "Ask for it to be sent again, signed with their current key, once you have verified that key.", "replaced-key", signerKeyIds);
}

function describe(accepted: TrustedSigner[], others: TrustedSigner[], inUse: boolean): string {
  const [first] = accepted;
  if (!inUse && accepted.length === 1) {
    if (isCurrentSigner(first)) {
      const signer = first.kind === "own" ? "you" : describePerson(first);
      return `Signed by ${signer} with a key that is no longer valid. This browser recorded this exact message while it still was.`;
    }
    return `${describeSigner(first)} This browser recorded this exact message before the key was replaced.`;
  }
  const signed = accepted.length === 1
    ? describeSigner(first)
    : `Signed with a key you verified for ${accepted.map(describePerson).join(" and for ")}. It does not show which of them signed.`;
  return others.length
    ? `${signed} ${others.map(describePerson).join(" and ")} used this same key before replacing it.`
    : signed;
}
