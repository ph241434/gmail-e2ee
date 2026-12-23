import "../src/style.css";
import "./extension.css";
import {
  assertRecipientsUnchanged,
  describeRecipientProblem,
  parseAddressList,
  resolveRecipients
} from "../src/contacts/recipients";
import { releaseIdentity, type UnlockedIdentity } from "../src/pgp/identityVault";
import { normalizeFingerprint } from "../src/pgp/keys";
import { encryptMessage } from "../src/pgp/message";
import { ContactStore } from "../src/storage/contactStorage";
import { element, frameId, onPageMessage, openUnlockWindow, postToPage, reportHeight } from "./frame";
import { MAX_ARMORED_LENGTH } from "./protocol";
import { loadUnlockedIdentity, onUnlockedIdentityChanged } from "./session";

// Compose frame: the message is typed here, on the extension's origin, and only the
// encrypted result is handed to the Gmail page.

const status = element<HTMLParagraphElement>("compose-status");
const unlockButton = element<HTMLButtonElement>("compose-unlock");
const form = element<HTMLFormElement>("compose-form");
const recipientsInput = element<HTMLInputElement>("compose-recipients");
const textInput = element<HTMLTextAreaElement>("compose-text");
const problems = element<HTMLUListElement>("compose-problems");
const encryptButton = element<HTMLButtonElement>("compose-encrypt");
const cancelButton = element<HTMLButtonElement>("compose-cancel");
const fallback = element<HTMLDivElement>("compose-fallback");
const armoredOutput = element<HTMLTextAreaElement>("compose-armored");
const copyButton = element<HTMLButtonElement>("compose-copy");
const contacts = new ContactStore();

/** How long the page has to place the encrypted text before it is offered for copying. */
const INSERT_TIMEOUT_MS = 5_000;

let busy = false;
let renderCount = 0;
/** The identity the text in the editor was written under. */
let writingAs: { fingerprint: string; email: string } | undefined;

/** Locks the fields while encrypting, so nothing typed meanwhile is lost with the finished message. */
function setBusy(value: boolean): void {
  busy = value;
  encryptButton.disabled = value;
  textInput.readOnly = value;
  recipientsInput.readOnly = value;
}

/** True for the identity the text was written under, including after that identity rotated its key. */
function isSameWriter(identity: UnlockedIdentity): boolean {
  return !writingAs || writingAs.fingerprint === identity.publicKey.fingerprint ||
    identity.retiredKeys.some((key) => normalizeFingerprint(key.getFingerprint()) === writingAs!.fingerprint);
}

/** Offers the finished message for copying. The text stays in the editor: nothing was placed in the email yet. */
function showFallback(armored: string): void {
  setBusy(false);
  armoredOutput.value = armored;
  fallback.hidden = false;
  showProblems(["Gmail did not take the encrypted text as it is. Copy it, close this panel, and paste it over everything in the message body."]);
}

function hideFallback(): void {
  if (fallback.hidden) return;
  fallback.hidden = true;
  armoredOutput.value = "";
  showProblems([]);
}

function showProblems(lines: string[]): void {
  problems.replaceChildren(...lines.map((line) => {
    const item = document.createElement("li");
    item.textContent = line;
    return item;
  }));
  problems.hidden = lines.length === 0;
}

/**
 * Shows the editor when unlocked and an unlock prompt when locked. Typed text is kept
 * across both for the same person, and cleared if someone else's identity is unlocked.
 */
async function renderLockState(): Promise<void> {
  const current = ++renderCount;
  let identity: UnlockedIdentity | undefined;
  try {
    identity = await loadUnlockedIdentity();
  } catch {
    identity = undefined;
  }
  // A lock or unlock that happened meanwhile has its own, newer call.
  if (current !== renderCount) {
    releaseIdentity(identity);
    return;
  }
  const unlocked = identity !== undefined;
  if (identity) {
    if (!isSameWriter(identity)) {
      const hadText = textInput.value !== "";
      textInput.value = "";
      hideFallback();
      showProblems(hadText ? [`The message written as ${writingAs!.email} was cleared because a different identity was unlocked.`] : []);
    }
    writingAs = { fingerprint: identity.publicKey.fingerprint, email: identity.publicKey.primaryUser.email };
  }
  if (identity) status.textContent = `Signing as ${identity.publicKey.primaryUser.email}.`;
  else status.textContent = "Unlock Gmail E2EE to write an encrypted message.";
  releaseIdentity(identity);
  form.hidden = !unlocked;
  unlockButton.hidden = unlocked;
}

let onInsertFailed: (() => void) | undefined;
let insertTimer: number | undefined;

/** Waits for the page to place the text. If it cannot, or never answers, the text is offered for copying. */
function awaitInsertion(armored: string): void {
  const fail = () => {
    clearTimeout(insertTimer);
    onInsertFailed = undefined;
    showFallback(armored);
  };
  onInsertFailed = fail;
  insertTimer = window.setTimeout(fail, INSERT_TIMEOUT_MS);
}

form.addEventListener("submit", async (event) => {
  event.preventDefault();
  if (busy) return;
  setBusy(true);
  hideFallback();
  showProblems([]);
  let identity: UnlockedIdentity | undefined;
  let handedOver = false;
  try {
    identity = await loadUnlockedIdentity();
    if (!identity || !isSameWriter(identity)) {
      await renderLockState();
      return;
    }
    const emails = parseAddressList(recipientsInput.value);
    if (emails.length === 0) throw new Error("Add at least one recipient.");
    const resolution = await resolveRecipients(contacts, emails, identity.publicKey);
    // Every recipient must be a verified contact. Leaving one out silently, or sending
    // to an unverified key, would both be worse than stopping.
    if (resolution.problems.length) {
      showProblems(resolution.problems.map(describeRecipientProblem));
      return;
    }
    const armored = await encryptMessage(
      textInput.value, resolution.ready.map((recipient) => recipient.key), identity.privateKey
    );
    // Encrypting takes a moment. Release the result only if everything it relied on still holds.
    await assertRecipientsUnchanged(contacts, resolution.ready, identity.publicKey);
    const now = await loadUnlockedIdentity();
    const stillUnlocked = now?.publicKey.fingerprint === identity.publicKey.fingerprint;
    releaseIdentity(now);
    if (!stillUnlocked) {
      throw new Error("Gmail E2EE was locked or changed identity while encrypting, so nothing was placed in the email. Try again.");
    }
    if (armored.length > MAX_ARMORED_LENGTH) throw new Error("This message is too long to place in an email.");
    // The text stays here until the page has confirmed the result: on success it removes this frame.
    handedOver = true;
    awaitInsertion(armored);
    postToPage({ type: "gmail-e2ee:encrypted", frameId, armored });
  } catch (error) {
    showProblems([error instanceof Error ? error.message : "Unable to encrypt."]);
  } finally {
    releaseIdentity(identity);
    if (!handedOver) setBusy(false);
  }
});

// Browsers do not let a frame from another origin open a confirm dialog, so discarding
// typed text takes a second click instead.
let discardArmed = false;
cancelButton.addEventListener("click", () => {
  if (textInput.value.trim() && !discardArmed) {
    discardArmed = true;
    cancelButton.textContent = "Discard message";
    return;
  }
  textInput.value = "";
  postToPage({ type: "gmail-e2ee:cancel", frameId });
});
copyButton.addEventListener("click", async () => {
  try {
    await navigator.clipboard.writeText(armoredOutput.value);
  } catch {
    armoredOutput.select();
    showProblems(["The browser blocked copying. The encrypted text is selected: press Ctrl+C (or Cmd+C on a Mac)."]);
    return;
  }
  showProblems(["Copied. Close this panel and paste over everything in the message body."]);
  discardArmed = true;
  cancelButton.textContent = "Close";
});
textInput.addEventListener("input", () => {
  // Edited text no longer matches what was encrypted.
  hideFallback();
  discardArmed = false;
  cancelButton.textContent = "Cancel";
});

unlockButton.addEventListener("click", openUnlockWindow);
onUnlockedIdentityChanged(() => void renderLockState());
onPageMessage((message) => {
  if (message.type === "gmail-e2ee:insert-failed") {
    onInsertFailed?.();
    return;
  }
  if (message.type !== "gmail-e2ee:compose") return;
  // Addresses read from the Gmail page are a starting point the user can correct.
  if (!recipientsInput.value) recipientsInput.value = message.recipients.join(", ");
});

void renderLockState();
reportHeight();
postToPage({ type: "gmail-e2ee:ready", frameId });
