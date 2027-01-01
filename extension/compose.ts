import "../src/style.css";
import "./extension.css";
import {
  assertRecipientsUnchanged,
  describeRecipientProblem,
  parseAddressList,
  resolveRecipients
} from "../src/contacts/recipients";
import { rememberSentMessage } from "../src/contacts/readMessage";
import { hasOwnKey, releaseIdentity, type UnlockedIdentity } from "../src/pgp/identityVault";
import { encryptMessage } from "../src/pgp/message";
import { ContactStore } from "../src/storage/contactStorage";
import { element, frameId, onPageMessage, openUnlockWindow, postToPage, reportHeight } from "./frame";
import { MAX_ARMORED_LENGTH } from "./protocol";
import { loadUnlockedIdentity, onContactsChanged, onUnlockedIdentityChanged, readUnlockedFingerprint } from "./session";

// Compose frame: the message is typed here, on the extension's origin, and only the
// encrypted result is handed to the Gmail page.

const status = element<HTMLParagraphElement>("compose-status");
const unlockButton = element<HTMLButtonElement>("compose-unlock");
const form = element<HTMLFormElement>("compose-form");
const recipientsInput = element<HTMLInputElement>("compose-recipients");
const recipientList = element<HTMLParagraphElement>("compose-recipient-list");
const recipientCount = element<HTMLSpanElement>("compose-recipient-count");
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
/**
 * Counts everything that makes work in progress out of date: a lock, another identity, a
 * changed contact, or closing the panel. An encrypted message is handed to the page only if
 * this has not moved since it was submitted.
 */
let generation = 0;
/** Numbers the messages handed to the page, so a late answer cannot be taken for a newer one. */
let attempts = 0;
/** The page may suggest recipients once, and only until the user changes or submits the list. */
let acceptsSuggestion = true;
/** The identity the text in the editor was written under. */
let writingAs: { fingerprint: string; email: string } | undefined;

/** Locks the fields while encrypting, so nothing typed meanwhile is lost with the finished message. */
function setBusy(value: boolean): void {
  busy = value;
  encryptButton.disabled = value;
  textInput.readOnly = value;
  recipientsInput.readOnly = value;
}

/**
 * Lists everyone the message would be encrypted to, as the app understands the field. The
 * field shows only what fits on one line, and what it holds may have come from the page.
 */
function showRecipients(): void {
  let emails: string[] = [];
  try {
    emails = parseAddressList(recipientsInput.value);
  } catch {
    // Nothing is encrypted until this is corrected, and trying to says what is wrong.
  }
  recipientList.textContent = emails.length ? `Goes to ${emails.join(", ")}` : "";
  recipientCount.textContent = emails.length ? `${emails.length} recipient${emails.length === 1 ? "" : "s"}` : "";
}

function setRecipients(value: string): void {
  recipientsInput.value = value;
  showRecipients();
}

/** True for the identity the text was written under, including after that identity rotated its key. */
function isSameWriter(identity: UnlockedIdentity): boolean {
  return !writingAs || hasOwnKey(identity, writingAs.fingerprint);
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

/** Withdraws a finished message that no longer matches the text, recipients, identity or contacts. */
function invalidateResult(): void {
  hideFallback();
  resetDiscard();
}

/** Shows the locked panel. Typed text stays in the hidden form for the same person. */
function showLocked(): void {
  status.textContent = "Unlock Gmail E2EE to write an encrypted message.";
  form.hidden = true;
  unlockButton.hidden = false;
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
  if (!identity) {
    showLocked();
    return;
  }
  if (!isSameWriter(identity)) {
    const hadText = textInput.value !== "";
    textInput.value = "";
    // Whom the other identity was writing to is theirs too.
    setRecipients("");
    acceptsSuggestion = false;
    invalidateResult();
    showProblems(hadText ? [`The message written as ${writingAs!.email} was cleared because a different identity was unlocked.`] : []);
  }
  writingAs = { fingerprint: identity.publicKey.fingerprint, email: identity.publicKey.primaryUser.email };
  status.textContent = `Signing as ${identity.publicKey.primaryUser.email}.`;
  releaseIdentity(identity);
  form.hidden = false;
  unlockButton.hidden = true;
}

let onInsertFailed: ((attempt: number) => void) | undefined;
let insertTimer: number | undefined;

/** Waits for the page to place the text. If it cannot, or never answers, the text is offered for copying. */
function awaitInsertion(attempt: number, armored: string): void {
  const handedOverIn = generation;
  const fail = (answered: number) => {
    if (answered !== attempt) return;
    clearTimeout(insertTimer);
    onInsertFailed = undefined;
    if (generation === handedOverIn) {
      showFallback(armored);
      return;
    }
    setBusy(false);
    showProblems(["Gmail did not take the encrypted text, and it is out of date now. Encrypt the message again."]);
  };
  onInsertFailed = fail;
  insertTimer = window.setTimeout(() => fail(attempt), INSERT_TIMEOUT_MS);
}

const LOCKED_MEANWHILE = "Gmail E2EE was locked or changed identity while encrypting, so nothing was placed in the email. Try again.";
const CONTACTS_CHANGED = "A saved contact changed while encrypting, so nothing was placed in the email. Check the recipients and try again.";
/** Why work in progress was last invalidated. */
let invalidatedBy = LOCKED_MEANWHILE;

function invalidateWork(reason: string): void {
  generation += 1;
  invalidatedBy = reason;
  invalidateResult();
}

form.addEventListener("submit", async (event) => {
  event.preventDefault();
  if (busy) return;
  setBusy(true);
  invalidateResult();
  showProblems([]);
  // Everything the user is submitting is read now, before anything else can happen.
  acceptsSuggestion = false;
  const submittedIn = generation;
  const text = textInput.value;
  const recipients = recipientsInput.value;
  let identity: UnlockedIdentity | undefined;
  let handedOver = false;
  try {
    const emails = parseAddressList(recipients);
    if (emails.length === 0) throw new Error("Add at least one recipient.");
    // The page can open this panel, fill in a recipient and lure one click to the button. Without
    // text there is nothing the user meant to sign.
    if (!text.trim()) throw new Error("Write a message first.");
    identity = await loadUnlockedIdentity();
    if (!identity || !isSameWriter(identity)) {
      await renderLockState();
      return;
    }
    const resolution = await resolveRecipients(contacts, emails, identity.publicKey);
    // Every recipient must be a verified contact. Leaving one out silently, or sending
    // to an unverified key, would both be worse than stopping.
    if (resolution.problems.length) {
      showProblems(resolution.problems.map(describeRecipientProblem));
      return;
    }
    const armored = await encryptMessage(
      text, resolution.ready.map((recipient) => recipient.key), identity.privateKey
    );
    await rememberSentMessage(contacts, armored, identity);
    // Encrypting takes a moment. Release the result only if everything it relied on still holds.
    const stillUnlocked = await readUnlockedFingerprint() === identity.publicKey.fingerprint;
    // Read last, from what is saved: the notice that a contact changed can arrive late or not at all.
    await assertRecipientsUnchanged(contacts, resolution.ready);
    // A lock or change noticed while those answers were on their way also counts. Nothing in
    // this panel can run between this check and handing the message over.
    if (generation !== submittedIn) throw new Error(invalidatedBy);
    if (!stillUnlocked) throw new Error(LOCKED_MEANWHILE);
    if (armored.length > MAX_ARMORED_LENGTH) throw new Error("This message is too long to place in an email.");
    // The text stays here until the page has confirmed the result: on success it removes this frame.
    handedOver = true;
    attempts += 1;
    awaitInsertion(attempts, armored);
    postToPage({ type: "gmail-e2ee:encrypted", frameId, attempt: attempts, armored });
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
function resetDiscard(): void {
  discardArmed = false;
  cancelButton.textContent = "Cancel";
}
cancelButton.addEventListener("click", () => {
  if (textInput.value.trim() && !discardArmed) {
    discardArmed = true;
    cancelButton.textContent = "Discard message";
    return;
  }
  invalidateWork(LOCKED_MEANWHILE);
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
// What was encrypted no longer matches edited text, or an edited list of recipients.
textInput.addEventListener("input", invalidateResult);
recipientsInput.addEventListener("input", () => {
  acceptsSuggestion = false;
  showRecipients();
  invalidateResult();
});

unlockButton.addEventListener("click", openUnlockWindow);
onUnlockedIdentityChanged((change) => {
  // Saving the same identity again changes nothing. Everything else ends work in progress at once.
  if (change.locked || !change.sameKeys) invalidateWork(LOCKED_MEANWHILE);
  if (change.locked) showLocked();
  void renderLockState();
});
onContactsChanged(() => invalidateWork(CONTACTS_CHANGED));
onPageMessage((message) => {
  if (message.type === "gmail-e2ee:insert-failed") {
    onInsertFailed?.(message.attempt);
    return;
  }
  if (message.type !== "gmail-e2ee:compose") return;
  // Addresses read from the Gmail page are a starting point the user can correct.
  if (!acceptsSuggestion) return;
  acceptsSuggestion = false;
  setRecipients(message.recipients.join(", "));
});

void renderLockState();
// The page sees the panel's height and sets its width, so it could tell from the lines the list
// takes which addresses the user typed. The height therefore always leaves room for two lines.
// A longer list makes the panel scroll.
const LIST_ROOM = 36;
reportHeight(() => form.hidden ? undefined
  : Math.ceil(document.body.getBoundingClientRect().height - recipientList.getBoundingClientRect().height) + LIST_ROOM);
postToPage({ type: "gmail-e2ee:ready", frameId });
