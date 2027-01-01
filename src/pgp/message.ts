import * as openpgp from "openpgp";
import { bytesToBase64, toUint8Array } from "../crypto/encoding";
import { canSignNow, inspectPublicKey, normalizeFingerprint, OPENPGP_CONFIG } from "./keys";

export class MessageEncryptionError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "MessageEncryptionError";
  }
}

export type DecryptFailureReason =
  | "malformed"       // not an OpenPGP message
  | "not-for-you"     // not encrypted to any of the reader's keys
  | "damaged"         // failed integrity checks
  | "unsigned"        // decrypted, but carries no signature
  | "unknown-signer"  // signed by a key that is not among the expected signers
  | "replaced-key"    // signed only by a key that has been replaced, and not known from before that
  | "outdated-key"    // signed only by an expected signer's key that is no longer valid, and not known from before that
  | "bad-signature";  // names an expected signer, but the signature does not verify

export class MessageDecryptionError extends Error {
  constructor(
    message: string,
    readonly reason: DecryptFailureReason = "damaged",
    /** Key IDs the message claims to be signed with, when known. */
    readonly signerKeyIds: string[] = []
  ) {
    super(message);
    this.name = "MessageDecryptionError";
  }
}

/** Keys that have been replaced. They vouch only for messages that `isKnown` recognises, never for a new one. */
export interface ReplacedSigners {
  keys: openpgp.PublicKey[];
  /**
   * Asked about a message signed with a replaced key, or with an expected signer's key that is
   * no longer valid, and only after that signature has been verified.
   */
  isKnown(signerFingerprint: string): Promise<boolean>;
}

export interface DecryptedMessage {
  text: string;
  /** Primary-key fingerprint of the verified signer. */
  signerFingerprint: string;
  /** False if the key that signed is not in use any more, and only `isKnown` vouches for the message. */
  current: boolean;
}

/**
 * Signs, then encrypts. The signature sits inside the encrypted data, so it cannot be
 * stripped and replaced by someone who only holds the ciphertext. The sender's own key
 * is always a recipient, so sent mail stays readable.
 */
export async function encryptMessage(
  text: string,
  recipients: openpgp.PublicKey[],
  sender: openpgp.PrivateKey
): Promise<string> {
  const senderPublic = sender.toPublic();
  // An expired identity still unlocks, to read old mail and to rotate, but must not send.
  if ((await inspectPublicKey(senderPublic)).validity !== "valid") {
    throw new MessageEncryptionError("Your own key has expired or was revoked. Rotate it in the key manager before sending.");
  }
  const encryptionKeys = uniqueByFingerprint([...recipients, senderPublic]);
  try {
    return await openpgp.encrypt({
      message: await openpgp.createMessage({ text }),
      encryptionKeys,
      signingKeys: sender,
      format: "armored",
      config: OPENPGP_CONFIG
    });
  } catch {
    throw new MessageEncryptionError("Unable to encrypt for these recipients. Check that their keys are valid.");
  }
}

/**
 * Decrypts and requires a valid signature from one of `expectedSigners`.
 * Plaintext is never returned unless the signature verified. `recipient` may list
 * several keys (the current key and retired ones); whichever the message names is used.
 *
 * A message signed only by one of the `replaced` keys is refused unless it is already known. So
 * is one signed by an expected signer's key or subkey that has expired or been withdrawn since.
 * The date in a signature is chosen by whoever holds the key, so it never makes one acceptable.
 */
export async function decryptMessage(
  armoredMessage: string,
  recipient: openpgp.PrivateKey | openpgp.PrivateKey[],
  expectedSigners: openpgp.PublicKey[],
  replaced: ReplacedSigners = { keys: [], isKnown: async () => false }
): Promise<DecryptedMessage> {
  // Current keys come first, here and in OpenPGP.js, which uses the first key a signature names.
  // These are copies: judging a key by one date marks it, which can change the answer for another.
  const signers = await Promise.all([...expectedSigners, ...replaced.keys].map((key) =>
    openpgp.readKey({ binaryKey: key.write(), config: OPENPGP_CONFIG })));
  type Result = Awaited<ReturnType<typeof openpgp.decrypt<string>>>;
  // Signatures are checked below rather than with expectSigned, so a failure can say
  // why. The decrypted text stays inside this function unless a signature verifies.
  const decryptWith = async (message: openpgp.Message<string>, verificationKeys: openpgp.PublicKey[]) => await openpgp.decrypt({
    message, decryptionKeys: recipient, verificationKeys, format: "utf8", config: OPENPGP_CONFIG
  }) as Result;
  const message = await readArmoredMessage(armoredMessage);
  let result: Result;
  try {
    result = await decryptWith(message, signers);
  } catch (error) {
    const detail = error instanceof Error ? error.message : "";
    throw /session key|decryption key|No (?:valid )?decryption/i.test(detail)
      ? new MessageDecryptionError("This message is not encrypted to your key.", "not-for-you")
      : new MessageDecryptionError("The message failed integrity checks or could not be decrypted.", "damaged");
  }
  if (result.signatures.length === 0) {
    throw new MessageDecryptionError("The message is not signed, so its sender cannot be confirmed.", "unsigned");
  }
  let namesExpectedSigner = false;
  const notInUse: { signerFingerprint: string; reason: DecryptFailureReason }[] = [];
  for (const [index, signature] of result.signatures.entries()) {
    const candidates = signers.filter((key) => key.getKeys(signature.keyID).length > 0);
    if (!candidates.length) continue;
    namesExpectedSigner = true;
    for (const candidate of candidates) {
      try {
        // More than one key can carry the same ID. OpenPGP.js tried only the first, so ask about each of the others.
        const checked = candidate === candidates[0]
          ? signature
          : (await decryptWith(await readArmoredMessage(armoredMessage), [candidate])).signatures[index];
        await checked.verified;
      } catch {
        continue;
      }
      const signerFingerprint = normalizeFingerprint(candidate.getFingerprint());
      const isReplaced = signers.indexOf(candidate) >= expectedSigners.length;
      if (!isReplaced && await canSignNow(candidate, signature.keyID)) return { text: result.data, signerFingerprint, current: true };
      notInUse.push({ signerFingerprint, reason: isReplaced ? "replaced-key" : "outdated-key" });
    }
  }
  for (const { signerFingerprint } of notInUse) {
    if (await replaced.isKnown(signerFingerprint)) return { text: result.data, signerFingerprint, current: false };
  }
  const signerKeyIds = result.signatures.map((signature) => signature.keyID.toHex().toUpperCase());
  if (notInUse.some(({ reason }) => reason === "outdated-key")) {
    throw new MessageDecryptionError("The message is signed only with a key that is no longer valid.", "outdated-key", signerKeyIds);
  }
  if (notInUse.length) {
    throw new MessageDecryptionError("The message is signed only with a key that has been replaced.", "replaced-key", signerKeyIds);
  }
  throw namesExpectedSigner
    ? new MessageDecryptionError("The signature does not match the message.", "bad-signature", signerKeyIds)
    : new MessageDecryptionError("The message is not signed by the expected sender.", "unknown-signer", signerKeyIds);
}

/**
 * Identifies one exact encrypted message: SHA-256 over its bytes, without the armor, whose
 * line breaks Gmail may change. It says nothing about the text to someone who has only this.
 */
export async function getMessageDigest(armoredMessage: string): Promise<string> {
  await readArmoredMessage(armoredMessage);
  const { data } = await openpgp.unarmor(armoredMessage.trim());
  return bytesToBase64(await crypto.subtle.digest("SHA-256", toUint8Array(data as Uint8Array<ArrayBuffer>)));
}

/** Lists the key IDs a message is encrypted to, without decrypting it. */
export async function getMessageRecipientKeyIds(armoredMessage: string): Promise<string[]> {
  const message = await readArmoredMessage(armoredMessage);
  return message.getEncryptionKeyIDs().map((keyId) => keyId.toHex().toUpperCase());
}

/** Key IDs (primary and subkeys) that identify this key in a message header. */
export function getKeyIds(key: openpgp.PublicKey): string[] {
  return key.getKeyIDs().map((keyId) => keyId.toHex().toUpperCase());
}

async function readArmoredMessage(armoredMessage: string): Promise<openpgp.Message<string>> {
  try {
    return await openpgp.readMessage({ armoredMessage: armoredMessage.trim(), config: OPENPGP_CONFIG });
  } catch {
    throw new MessageDecryptionError("Enter a valid armored OpenPGP message.", "malformed");
  }
}

function uniqueByFingerprint(keys: openpgp.PublicKey[]): openpgp.PublicKey[] {
  const seen = new Set<string>();
  return keys.filter((key) => {
    const fingerprint = key.getFingerprint();
    if (seen.has(fingerprint)) return false;
    seen.add(fingerprint);
    return true;
  });
}
