import { getDecryptionKeys, type UnlockedIdentity } from "../pgp/identityVault";
import { normalizeFingerprint, parseRetiredPublicKey } from "../pgp/keys";
import { decryptMessage, getMessageDigest, MessageDecryptionError } from "../pgp/message";
import type { VerifiedMessage } from "../storage/contactStorage";
import type { Contact } from "./contact";
import { describePerson, describeSigner, isCurrentSigner, type TrustedSigner } from "./signers";

// The trust policy for reading. A message signed with a key in use now is accepted. One signed
// only with a replaced key is refused, because whoever got hold of that key can still sign with
// it, and can date the message as they like. The one exception is a message this browser
// recorded as verified while the key was still current: those exact bytes cannot be new.

/** The slice of ContactStore this module needs. */
export interface MessageHistory {
  listReadable(): Promise<{ contacts: Contact[] }>;
  rememberVerifiedMessage(message: VerifiedMessage): Promise<boolean>;
  isVerifiedMessage(message: VerifiedMessage): Promise<boolean>;
}

export interface ReadMessage {
  text: string;
  signerFingerprint: string;
  /** False for an earlier message that only the local record vouches for. Never show that as verified now. */
  current: boolean;
  /** Everyone this signature is accepted from. More than one if they share the key. */
  signers: TrustedSigner[];
  description: string;
  /** Set when nothing shows that the message is from before the signer's key expired. Never show that as fully verified. */
  caution?: string;
}

const KEY_EXPIRED = "This key has expired, and this browser has no record of the message from before then. " +
  "The date on a message proves nothing. If it matters, ask the sender to confirm it, and for their updated key.";
const OWN_KEY_EXPIRED = "Your key has expired, and this browser has no record of the message from before then. " +
  "The date on a message proves nothing.";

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
  /** Those of a key's owners, by default its previous ones, for whom this exact message is on record. */
  const recorded = async (fingerprint: string, among = replaced): Promise<TrustedSigner[]> => {
    const found: TrustedSigner[] = [];
    for (const signer of among.filter((candidate) => candidate.fingerprint === fingerprint)) {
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
    throw await explainReplacedKey(error, replaced, history);
  }

  const { text, signerFingerprint } = decrypted;
  const isSigner = (signer: TrustedSigner) => signer.fingerprint === signerFingerprint;
  const now = current.filter(isSigner);
  const own = now.find((signer) => signer.kind === "own");
  if (own) now.splice(0, now.length, own);
  // The date in a signature is chosen by whoever holds the key, so only a record shows that a message is old.
  const doubtful = now.length > 0 && now.every(({ expired }) => expired) && !(await recorded(signerFingerprint, now)).length;
  if (remember && !doubtful) {
    for (const signer of now.filter(({ kind }) => kind !== "session")) {
      // Without the record this message is refused once the key is replaced, which is safe.
      await history.rememberVerifiedMessage(recordFor(signer, readers[0])).catch(() => false);
    }
  }
  const before = own ? [] : await recorded(signerFingerprint);
  const accepted = [...now, ...before];
  const others = own || !now.length ? [] : replaced.filter((signer) => isSigner(signer) && !before.includes(signer));
  return {
    text, signerFingerprint, current: now.length > 0, signers: accepted, description: describe(accepted, others),
    ...(doubtful ? { caution: own ? OWN_KEY_EXPIRED : KEY_EXPIRED } : {})
  };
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

/** Turns a refusal that involves a replaced key into a warning that says whose it was and what to do. */
async function explainReplacedKey(error: unknown, replaced: TrustedSigner[], history: MessageHistory): Promise<unknown> {
  if (!(error instanceof MessageDecryptionError)) return error;
  const { reason, signerKeyIds } = error;
  let owners: { name: string; email: string }[] = [];
  if (reason === "replaced-key") {
    const signed = replaced.filter(({ key }) => key.getKeyIDs().some((id) => signerKeyIds.includes(id.toHex().toUpperCase())));
    if (signed.some(({ kind }) => kind === "own-previous")) {
      return new MessageDecryptionError(
        "Security warning: this message is signed with an earlier key of yours, and this browser has no record of it from before you replaced that key. " +
        "Someone else may have that key now, so the message is not shown. The date on a message proves nothing. " +
        "If you wrote it, send it again so that it is signed with your current key.", reason, signerKeyIds);
    }
    owners = signed;
  } else if (reason === "unknown-signer") {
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

function describe(accepted: TrustedSigner[], others: TrustedSigner[]): string {
  const [first] = accepted;
  if (!isCurrentSigner(first) && accepted.length === 1) {
    return `${describeSigner(first)} This browser recorded this exact message before the key was replaced.`;
  }
  const signed = accepted.length === 1
    ? describeSigner(first)
    : `Signed with a key you verified for ${accepted.map(describePerson).join(" and for ")}. It does not show which of them signed.`;
  return others.length
    ? `${signed} ${others.map(describePerson).join(" and ")} used this same key before replacing it.`
    : signed;
}
