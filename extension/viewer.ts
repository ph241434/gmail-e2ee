import "../src/style.css";
import "./extension.css";
import { readMessage } from "../src/contacts/readMessage";
import { listTrustedSigners } from "../src/contacts/signers";
import { releaseIdentity, type UnlockedIdentity } from "../src/pgp/identityVault";
import { formatFingerprint } from "../src/pgp/keys";
import { MessageDecryptionError } from "../src/pgp/message";
import { ContactStore } from "../src/storage/contactStorage";
import { element, frameId, onPageMessage, openUnlockWindow, postToPage, reportHeight } from "./frame";
import { heightForLength } from "./panelHeight";
import { EXPIRY_CHECK_MS, loadUnlockedIdentity, onContactsChanged, onUnlockedIdentityChanged } from "./session";

// Reader frame: decrypts one message and shows it. The Gmail page supplies the armored
// text and the sender address it displays; it never receives anything back but a height.

const status = element<HTMLParagraphElement>("viewer-status");
const warning = element<HTMLParagraphElement>("viewer-warning");
const text = element<HTMLPreElement>("viewer-text");
const unlockButton = element<HTMLButtonElement>("viewer-unlock");
const contacts = new ContactStore();

let armored: string | undefined;
let claimedSender: string | undefined;
let renderCount = 0;
/** The panel's height while it shows a result. The other states are the same for every message and set their own. */
let resultHeight: number | undefined;
const updateHeight = reportHeight(() => resultHeight);
/** What was saved about contacts when the text on screen was accepted. Absent while no text is shown. */
let shownUnder: string | undefined;

/** Any change to a contact, or a newly recorded revocation, gives another answer. */
async function describeContacts(): Promise<string> {
  const { revisions, revoked } = await contacts.snapshot();
  return JSON.stringify([[...revisions], [...revoked]]);
}

function show(state: { status: string; mode: "info" | "ok" | "error"; text?: string; warning?: string; locked?: boolean }): void {
  status.textContent = state.status;
  status.dataset.mode = state.mode;
  warning.hidden = !state.warning;
  warning.textContent = state.warning ?? "";
  text.hidden = state.text === undefined;
  // textContent only: message content is never interpreted as markup.
  text.textContent = state.text ?? "";
  unlockButton.hidden = !state.locked;
  // The same for a short text and for any reason not to show one.
  resultHeight = state.text !== undefined || state.mode === "error" ? heightForLength(state.text?.length ?? 0) : undefined;
  updateHeight();
}

function explain(error: unknown): string {
  if (!(error instanceof MessageDecryptionError)) return "This message could not be read.";
  switch (error.reason) {
    case "malformed": return "This is not a complete OpenPGP message. Open the full message if Gmail has clipped it.";
    case "not-for-you": return "This message is not encrypted to your key.";
    case "damaged": return "This message was changed or damaged and cannot be trusted.";
    case "unsigned": return "This message is not signed, so its sender cannot be confirmed. It is not shown.";
    case "bad-signature": return "The signature does not match this message. It is not shown.";
    case "unknown-signer":
      return `Signed with a key you have not verified (key ID ${error.signerKeyIds.join(", ") || "unknown"}). ` +
        "Save and verify the sender in the key manager to read it.";
    case "replaced-key": return "Not shown: signed with a key that has been replaced.";
    case "outdated-key": return "Not shown: signed with a key that is no longer valid.";
  }
}

async function render(): Promise<void> {
  const current = ++renderCount;
  shownUnder = undefined;
  if (armored === undefined) return;
  // Clear anything on screen first, so plaintext never outlives a lock or a withdrawn verification.
  show({ status: "Decrypting...", mode: "info" });
  let identity: UnlockedIdentity | undefined;
  try {
    identity = await loadUnlockedIdentity();
    if (current !== renderCount) return;
    if (!identity) {
      show({ status: "Encrypted message. Unlock Gmail E2EE to read it.", mode: "info", locked: true });
      return;
    }
    const decidedUnder = await describeContacts();
    const signers = await listTrustedSigners(contacts, identity);
    const message = await readMessage({ armored, identity, signers, history: contacts, remember: true });
    // Read last, from what is saved: the notice that a contact changed can arrive late or not at all.
    const unchanged = await describeContacts() === decidedUnder;
    if (current !== renderCount) return;
    if (!unchanged) {
      void render();
      return;
    }
    const emails = message.signers.map((signer) => signer.email);
    // The page's idea of the sender is only a hint; say so when it disagrees with the signature.
    const mismatch = claimedSender && !emails.includes(claimedSender)
      ? emails[0]
        ? `Gmail shows this message as from ${claimedSender}, but it was signed by ${emails.filter(Boolean).join(" or ")}.`
        : `Gmail shows this message as from ${claimedSender}, but nothing here confirms that this key is theirs. Key ${formatFingerprint(message.signerFingerprint)}.`
      : undefined;
    show({
      status: message.current ? `Decrypted. ${message.description}` : `Earlier message. ${message.description}`,
      // Only a key in use now earns the look of a verified message.
      mode: message.current ? "ok" : "info",
      text: message.text || "(empty message)", warning: mismatch
    });
    shownUnder = decidedUnder;
  } catch (error) {
    if (current !== renderCount) return;
    const oldKey = error instanceof MessageDecryptionError && (error.reason === "replaced-key" || error.reason === "outdated-key");
    show({ status: explain(error), mode: "error", warning: oldKey ? error.message : undefined });
  } finally {
    releaseIdentity(identity);
  }
}

unlockButton.addEventListener("click", openUnlockWindow);
onUnlockedIdentityChanged(() => void render());
// Verifying a contact can make this message readable, and withdrawing it must hide it again.
onContactsChanged(() => void render());

/** Starts over if the text on screen was accepted under contacts that have changed since, or that cannot be read. */
async function checkContacts(): Promise<void> {
  const shown = shownUnder;
  if (shown === undefined) return;
  const now = await describeContacts().catch(() => undefined);
  if (shownUnder === shown && now !== shown) void render();
}
setInterval(() => void checkContacts(), EXPIRY_CHECK_MS);
document.addEventListener("visibilitychange", () => void checkContacts());

onPageMessage((message) => {
  if (message.type !== "gmail-e2ee:show") return;
  armored = message.armored;
  claimedSender = message.claimedSender?.trim().toLowerCase();
  void render();
});

postToPage({ type: "gmail-e2ee:ready", frameId });
