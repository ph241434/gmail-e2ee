import "../src/style.css";
import "./extension.css";
import { releaseIdentity, unlockIdentityVault, type UnlockedIdentity } from "../src/pgp/identityVault";
import { formatFingerprint } from "../src/pgp/keys";
import { IdentityVaultConflictError, isSameVault, loadIdentityVault } from "../src/storage/identityVaultStorage";
import { clearPassphraseProblem, explainPassphraseProblems } from "../src/ui/passphraseProblem";
import {
  beginUnlock,
  clearUnlockedIdentity,
  loadUnlockedIdentity,
  onUnlockedIdentityChanged,
  publishUnlockedIdentity
} from "./session";

// The popup is drawn by Chrome itself, so it is the safe place to type the vault
// passphrase. It only locks and unlocks; it never shows message text.

const lockStatus = element<HTMLSpanElement>("lock-status");
const message = element<HTMLParagraphElement>("popup-message");
const identitySummary = element<HTMLDivElement>("identity-summary");
const identityUserId = element<HTMLSpanElement>("identity-user-id");
const identityFingerprint = element<HTMLElement>("identity-fingerprint");
const unlockForm = element<HTMLFormElement>("unlock-form");
const passphraseInput = element<HTMLInputElement>("unlock-passphrase");
const unlockButton = element<HTMLButtonElement>("unlock");
const lockButton = element<HTMLButtonElement>("lock");
const keyManagerButton = element<HTMLButtonElement>("open-key-manager");

type Mode = "unlocked" | "locked" | "setup" | "unavailable";

let busy = false;
let renderCount = 0;
/** The lock state the message goes with, or undefined until the next render finds out. */
let messageMode: Mode | undefined;

function say(text: string, mode?: Mode): void {
  message.textContent = text;
  messageMode = mode;
}

unlockForm.addEventListener("submit", async (event) => {
  event.preventDefault();
  if (busy) return;
  busy = true;
  unlockButton.disabled = true;
  say("Unlocking...");
  let identity: UnlockedIdentity | undefined;
  try {
    const attempt = await beginUnlock();
    const vault = await loadIdentityVault();
    if (vault === undefined) throw new Error("No saved identity. Open the key manager to create one.");
    identity = await unlockIdentityVault(vault, passphraseInput.value);
    // Unlocking takes a moment. Never share an identity that was locked, replaced or deleted meanwhile.
    await publishUnlockedIdentity(identity, attempt, async () => {
      if (!isSameVault(vault, await loadIdentityVault())) throw new IdentityVaultConflictError();
    });
    say("Unlocked.", "unlocked");
  } catch (error) {
    say(error instanceof Error ? error.message : "Unable to unlock.");
  } finally {
    // The shared copy lives in session storage; this page does not need its own.
    releaseIdentity(identity);
    passphraseInput.value = "";
    busy = false;
    unlockButton.disabled = false;
    await render();
  }
});

lockButton.addEventListener("click", async () => {
  try {
    await clearUnlockedIdentity();
    say("Locked.", "locked");
  } catch {
    // Belongs to the unlocked state: if the lock took effect after all, the next render drops it.
    say("Locking failed. Try again, or close the browser to lock.", "unlocked");
  }
  await render();
});

keyManagerButton.addEventListener("click", () => void chrome.runtime.openOptionsPage());

onUnlockedIdentityChanged(() => void render());

async function render(): Promise<void> {
  const current = ++renderCount;
  let identity: UnlockedIdentity | undefined;
  let failure: string | undefined;
  let vaultExists: boolean | undefined;
  try {
    identity = await loadUnlockedIdentity();
    vaultExists = (await loadIdentityVault()) !== undefined;
  } catch (error) {
    failure = error instanceof Error ? error.message : "Storage is unavailable.";
  }
  // A lock or unlock that happened meanwhile has its own, newer call.
  if (current !== renderCount) {
    releaseIdentity(identity);
    return;
  }
  const mode: Mode = identity ? "unlocked" : vaultExists === undefined ? "unavailable" : vaultExists ? "locked" : "setup";
  if (failure !== undefined) say(failure, mode);
  lockStatus.textContent = { unlocked: "Unlocked", locked: "Locked", setup: "No saved identity", unavailable: "Storage unavailable" }[mode];
  lockStatus.dataset.mode = mode;
  // This page can stay open as a window of its own. Once another window locks or unlocks,
  // the last message here is out of date and would contradict the state shown above.
  if (!busy) {
    messageMode ??= mode;
    if (messageMode !== mode) say("", mode);
  }
  identitySummary.hidden = !identity;
  if (identity) {
    const user = identity.publicKey.primaryUser;
    identityUserId.textContent = `${user.name} <${user.email}>`;
    identityFingerprint.textContent = formatFingerprint(identity.publicKey.fingerprint);
  }
  unlockForm.hidden = mode !== "locked";
  if (mode !== "locked") clearPassphraseProblem(passphraseInput);
  lockButton.hidden = mode !== "unlocked";
  keyManagerButton.textContent = mode === "setup" ? "Set up in key manager" : "Open key manager";
  if (mode === "locked" && !busy) passphraseInput.focus();
  // Only the fingerprint and name were needed; drop this page's copy of the key.
  releaseIdentity(identity);
}

function element<T extends HTMLElement>(id: string): T {
  const found = document.getElementById(id);
  if (!found) throw new Error(`Element "${id}" was not found.`);
  return found as T;
}

explainPassphraseProblems();
void render();
