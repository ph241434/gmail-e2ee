import "./style.css";
import "./keyManager.css";
import {
  changeVaultPassphrase,
  createIdentityVault,
  createTemporaryIdentity,
  IDENTITY_VAULT_MAX_PASSPHRASE_LENGTH,
  IDENTITY_VAULT_MAX_RETIRED_KEYS,
  IDENTITY_VAULT_MIN_PASSPHRASE_LENGTH,
  IdentityVaultUnlockError,
  unlockIdentityVault,
  rotateIdentityVault,
  hasOwnKey,
  isSameIdentity,
  releaseIdentity,
  type IdentityVault,
  type UnlockedIdentity
} from "./pgp/identityVault";
import type { Contact } from "./contacts/contact";
import { readContactBackup, type ContactRestorePlan } from "./contacts/contactBackup";
import { assertRecipientsUnchanged, describeRecipientProblem, parseAddressList, resolveRecipients } from "./contacts/recipients";
import { readMessage, rememberSentMessage } from "./contacts/readMessage";
import { isSameSigner } from "./contacts/signers";
import { createIdentityBackup, exportPrivateKey, importPrivateKey, restoreIdentityBackup } from "./pgp/identityBackup";
import { formatFingerprint } from "./pgp/keys";
import { RecoveryCodeError, type RecoveryCopy } from "./pgp/recovery";
import { encryptMessage, getKeyIds, getMessageRecipientKeyIds } from "./pgp/message";
import {
  deleteIdentityVault,
  IdentityVaultConflictError,
  isSameVault,
  loadIdentityVault,
  saveIdentityVault
} from "./storage/identityVaultStorage";
import type { PreparedRestore } from "./storage/contactStorage";
import { isPublicKeyVerified } from "./trust/publicKeyTrust";
import { getVaultView, KeySession, type ActiveKeySource } from "./ui/keySession";
import { ContactController } from "./ui/contactController";
import { getNextStep, guideMemory, type GuideStep } from "./ui/setupGuide";
import { clearPassphraseProblem, explainPassphraseProblems, showPassphraseProblem } from "./ui/passphraseProblem";
import {
  recoverFromFileHtml, recoverLockedVaultHtml, RecoveryPanel, recoverySettingsHtml, renewRecoveryHtml
} from "./ui/recoveryPanel";
import { getSessionBridge, LockedMeanwhileError, type SessionChange, type UnlockAttempt } from "./ui/sessionBridge";

const TEMPORARY_IDENTITY = { name: "Temporary identity", email: "temporary@example.invalid" };

const session = new KeySession();
/**
 * The saved vault as this window last loaded or saved it. Writes name the vault they mean
 * to replace, so a window left open cannot overwrite an identity saved in another one.
 */
let savedVault: unknown;
/** Counts locks and switches of the shared identity. Work begun under an earlier count is discarded. */
let generation = 0;
/** Counts locks alone, to notice one that lands while this window is sharing an identity. */
let locksSeen = 0;
/** Counts changes other windows made to saved contacts. */
let contactChanges = 0;
/** The key the draft was written under, so a different identity never inherits it. */
let draftWriter: string | undefined;
/** What to catch up on once the running operation ends. */
const pending = { identity: false, contacts: false };
/** Counts checks of the shared lock state, so a slow one cannot undo a newer one. */
let syncCount = 0;
let storageReady = false;
let isBusy = false;
/** Key IDs of the extra recipients of the last message encrypted here, for labelling. */
let extraRecipientLabels = new Map<string, string>();

const app = document.querySelector<HTMLDivElement>("#app");
if (!app) throw new Error("App root was not found.");

const passphraseAttributes = `type="password" minlength="${IDENTITY_VAULT_MIN_PASSPHRASE_LENGTH}"
  maxlength="${IDENTITY_VAULT_MAX_PASSPHRASE_LENGTH}" autocomplete="new-password"
  autocapitalize="none" spellcheck="false" required`;

function identityFields(prefix: string): string {
  return `
    <div class="passphrase-field">
      <label for="${prefix}-name">Your name</label>
      <input id="${prefix}-name" type="text" maxlength="80" autocomplete="name" required>
    </div>
    <div class="passphrase-field">
      <label for="${prefix}-email">Your email</label>
      <input id="${prefix}-email" type="email" maxlength="254" autocomplete="email" required>
    </div>`;
}

/** One public key: whose it is, its fingerprint, and the decision to trust it. */
function keyCard(slot: "recipient" | "sender", textLabel: string): string {
  return `
    <article class="key-card">
      <p class="key-owner"><span id="${slot}-key-name"></span> <span id="${slot}-key-email"></span>
        <span id="${slot}-trust-status" class="trust-status">Unverified</span></p>
      <p id="${slot}-key-warning" class="key-warning" role="alert" hidden></p>
      <div class="key-trust">
        <p id="${slot}-compare" class="form-note" hidden></p>
        <code id="${slot}-fingerprint" class="fingerprint-value" aria-label="OpenPGP fingerprint">No key loaded</code>
        <label class="trust-checkbox" for="verify-${slot}-key">
          <input id="verify-${slot}-key" type="checkbox" disabled>
          <span id="${slot}-verification-label"></span>
        </label>
      </div>
      <details id="${slot}-key-details" class="key-details">
        <summary>Key and details</summary>
        <label for="${slot}-public-key">${textLabel}</label>
        <textarea id="${slot}-public-key" class="public-key-input" spellcheck="false" placeholder="-----BEGIN PGP PUBLIC KEY BLOCK-----"></textarea>
        <div class="button-row">
          <button id="import-${slot}-key" type="button" disabled>Import public key</button>
          <button id="copy-${slot}-key" class="link-button" type="button" disabled>Copy this key</button>
        </div>
        <div id="${slot}-contact-editor"></div>
      </details>
    </article>`;
}

app.innerHTML = `
  <header class="app-header">
    <div class="masthead">
      <strong>Gmail E2EE</strong>
      <div id="masthead-actions" class="masthead-actions">
        <span id="vault-status" role="status">Checking vault...</span>
      </div>
    </div>
    <p id="operation-status" class="operation-status" role="status" aria-live="polite" aria-atomic="true"></p>
  </header>
  <main class="app-shell">
    <section id="home-view" aria-labelledby="home-heading">
      <h1 id="home-heading" tabindex="-1">Your identity</h1>
      <p id="setup-intro" class="lead" hidden>It lets others send you mail that only you can read.</p>
      <form id="vault-form" class="vault-controls">
        <div id="identity-fields" class="vault-controls">${identityFields("identity")}</div>
        <div id="passphrase-field" class="passphrase-field">
          <label for="vault-passphrase">Vault passphrase</label>
          <input id="vault-passphrase" ${passphraseAttributes}>
        </div>
        <p id="passphrase-hint" class="form-note" hidden>At least ${IDENTITY_VAULT_MIN_PASSPHRASE_LENGTH} characters. Nobody can reset it for you, but you can set up a recovery code afterwards.</p>
        <div id="vault-form-actions" class="button-row">
          <button id="vault-action" type="submit" form="vault-form" disabled>Create identity</button>
          <button id="go-to-restore" class="link-button" type="button" hidden>Restore a backup</button>
        </div>
      </form>
      ${recoverLockedVaultHtml(passphraseAttributes)}
      <p id="data-notice" class="form-note data-notice" hidden>Your name, email address, keys and contacts stay in this browser. On Gmail pages, Gmail E2EE reads the sender, the recipients and encrypted messages, so that it can encrypt and decrypt. Nothing is sent to the developer or any other service. By creating, restoring or importing an identity, you agree to this.</p>
      <div id="identity-summary" hidden>
        <p id="identity-user-id" class="identity-user"></p>
        <div class="button-row">
          <button id="copy-identity-key" type="button">Copy my public key</button>
          <details class="own-fingerprint">
            <summary>Show fingerprint</summary>
            <code id="identity-fingerprint" class="fingerprint-value" aria-label="Your OpenPGP fingerprint"></code>
            <p class="form-note">Read it out when a contact checks your key.</p>
          </details>
        </div>
      </div>
      <p id="setup-next" class="setup-next" hidden><span id="setup-next-text"></span> <button id="setup-next-action" class="link-button" type="button"></button></p>

      <section id="contacts-section" aria-labelledby="contacts-heading">
        <div class="section-heading">
          <h2 id="contacts-heading">Contacts</h2>
          <button id="add-contact" class="link-button" type="button">Add a contact</button>
        </div>
        <div id="contact-notices"></div>
        <ul id="contact-list" class="rows contact-list" aria-labelledby="contacts-heading"></ul>
        <p id="contact-list-empty" class="form-note" hidden>No contacts yet.</p>
      </section>
      <nav class="page-links" aria-label="More">
        <button id="go-to-settings" class="link-button" type="button">Settings</button>
        <button id="go-to-tools" class="link-button" type="button">Write without Gmail</button>
      </nav>
    </section>

    <section id="contact-view" aria-labelledby="contact-heading" hidden>
      <button class="link-button back" type="button">Back</button>
      <h1 id="contact-heading" tabindex="-1">Add a contact</h1>
      ${keyCard("recipient", "Their public key")}
    </section>

    <section id="settings-view" aria-labelledby="settings-heading" hidden>
      <button class="link-button back" type="button">Back</button>
      <h1 id="settings-heading" tabindex="-1">Settings</h1>
      <h2>Backup</h2>
      <div class="rows">
        <details class="setting">
          <summary>Download backup<span id="backup-state" class="row-state"></span></summary>
          <form id="download-backup-form" class="vault-controls" hidden>
            <div class="passphrase-field">
              <label for="backup-passphrase">Vault passphrase, to seal the backup</label>
              <input id="backup-passphrase" ${passphraseAttributes.replace("new-password", "current-password")}>
            </div>
            <button id="download-backup" class="secondary-button" type="submit">Download backup</button>
            <p class="form-note">Holds your keys and your contacts, with their verification, revocations and key history. It opens only with this passphrase.</p>
          </form>
        </details>
        <details class="setting">
          <summary>Restore backup</summary>
          <form id="restore-backup-form" class="vault-controls">
            <div class="passphrase-field">
              <label for="restore-file">Backup file to restore</label>
              <input id="restore-file" type="file" accept=".json,application/json" required>
            </div>
            <div class="passphrase-field">
              <label for="restore-passphrase">Vault passphrase of that backup</label>
              <input id="restore-passphrase" ${passphraseAttributes.replace("new-password", "current-password")}>
            </div>
            <button id="restore-backup" class="secondary-button" type="submit">Restore backup</button>
          </form>
        </details>
        <details class="setting">
          <summary>Recovery code<span id="recovery-status" class="row-state"></span></summary>
          ${recoverySettingsHtml(passphraseAttributes)}
        </details>
        <details class="setting">
          <summary>Recover from a recovery file</summary>
          ${recoverFromFileHtml(passphraseAttributes)}
        </details>
      </div>
      <h2>Key</h2>
      <div class="rows">
        <details class="setting">
          <summary>Change passphrase</summary>
          <form id="change-passphrase-form" class="vault-controls" hidden>
            <div class="passphrase-field">
              <label for="current-passphrase">Current vault passphrase</label>
              <input id="current-passphrase" ${passphraseAttributes.replace("new-password", "current-password")}>
            </div>
            <div class="passphrase-field">
              <label for="changed-passphrase">New passphrase</label>
              <input id="changed-passphrase" ${passphraseAttributes}>
            </div>
            <div class="passphrase-field">
              <label for="confirm-passphrase">New passphrase again</label>
              <input id="confirm-passphrase" ${passphraseAttributes}>
            </div>
            <button id="change-passphrase" class="secondary-button" type="submit">Change passphrase</button>
            <p class="form-note">Your keys, contacts and mail stay as they are, and you unlock again with the new passphrase. Backups you already have still open only with the passphrase they were made with. A forgotten passphrase can be replaced only with a recovery code that you set up beforehand.</p>
          </form>
        </details>
        <details class="setting">
          <summary>Rotate key</summary>
          <p class="form-note">Replaces your key with a new one and keeps the old one for reading earlier mail. Your contacts then need your new public key.</p>
          <form id="rotate-key-form" class="vault-controls" hidden>
            <div class="passphrase-field">
              <label for="rotate-passphrase">Vault passphrase, to rotate your key</label>
              <input id="rotate-passphrase" ${passphraseAttributes.replace("new-password", "current-password")}>
            </div>
            ${renewRecoveryHtml}
            <button id="rotate-key" class="secondary-button" type="submit">Rotate key</button>
          </form>
        </details>
        <details class="setting">
          <summary>Export private key</summary>
          <p class="form-note">For use in another OpenPGP app, such as GnuPG or Thunderbird. Keep the file as safe as the key itself.</p>
          <form id="export-key-form" class="vault-controls" hidden>
            <div class="passphrase-field">
              <label for="export-passphrase">New passphrase for the exported key</label>
              <input id="export-passphrase" ${passphraseAttributes}>
            </div>
            <button id="export-key" class="secondary-button" type="submit">Export private key</button>
          </form>
        </details>
        <details class="setting">
          <summary>Import private key</summary>
          <p class="form-note">Use a key you already have from another OpenPGP app as your identity here.</p>
          <form id="import-key-form" class="import-key-form">
            <label for="import-key-text">Existing OpenPGP private key to import</label>
            <textarea id="import-key-text" class="public-key-input" spellcheck="false" autocomplete="off" required
              placeholder="-----BEGIN PGP PRIVATE KEY BLOCK-----"></textarea>
            <div class="vault-controls">
              <div class="passphrase-field">
                <label for="import-key-passphrase">Passphrase of that key, if it has one</label>
                <input id="import-key-passphrase" type="password" maxlength="1024" autocomplete="off" autocapitalize="none" spellcheck="false">
              </div>
              <div class="passphrase-field">
                <label for="import-vault-passphrase">New vault passphrase</label>
                <input id="import-vault-passphrase" ${passphraseAttributes}>
              </div>
              <button id="import-key" class="secondary-button" type="submit">Import key</button>
            </div>
          </form>
        </details>
      </div>
      <h2>This browser</h2>
      <div class="rows">
        <details class="setting">
          <summary>Use a temporary identity</summary>
          <p class="form-note">For trying things out. It is never saved, and is gone when you close this page.</p>
          <button id="generate-keys" class="secondary-button" type="button">Use a temporary identity</button>
        </details>
        <details class="setting">
          <summary>Start a new identity</summary>
          <p class="form-note">Creates a new key under the name and address you enter here. A saved identity is replaced, and mail encrypted to it can no longer be read.</p>
          <form id="replace-vault-form" class="vault-controls" hidden>
            ${identityFields("replace")}
            <div class="passphrase-field">
              <label for="new-vault-passphrase">New vault passphrase</label>
              <input id="new-vault-passphrase" ${passphraseAttributes}>
            </div>
            <button id="replace-vault" type="submit">Replace vault</button>
          </form>
        </details>
        <details class="setting danger">
          <summary>Delete vault</summary>
          <p class="form-note">Removes your identity from this browser. Without a backup, mail encrypted to it can never be read again.</p>
          <button id="delete-vault" class="danger-button" type="button" hidden>Delete vault</button>
        </details>
      </div>
    </section>

    <section id="tools-view" aria-labelledby="tools-heading" hidden>
      <button class="link-button back" type="button">Back</button>
      <h1 id="tools-heading" tabindex="-1">Write without Gmail</h1>
      <p class="lead">Copy the encrypted text into any mail program, or paste a message you received to read it.</p>
      <div id="recipient-contact-picker"></div>
      <p id="message-target" class="form-note"></p>
      <label for="extra-recipients">Also send to (emails of verified contacts)</label>
      <input id="extra-recipients" type="text" spellcheck="false" autocomplete="off">
      <label for="plaintext">Message to send</label>
      <textarea id="plaintext" spellcheck="false" writingsuggestions="false"></textarea>
      <div class="button-row"><button id="encrypt" type="button" disabled>Sign and encrypt</button></div>

      <label for="encrypted-package" class="tools-step">Encrypted message</label>
      <textarea id="encrypted-package" spellcheck="false" placeholder="-----BEGIN PGP MESSAGE----- appears here, or paste one you received"></textarea>
      <p class="form-note package-note">Encrypted to: <span id="message-recipients">No message</span></p>
      <div class="button-row"><button id="copy-package" class="secondary-button" type="button" disabled>Copy encrypted message</button></div>

      <div id="sender-contact-picker" class="tools-step"></div>
      ${keyCard("sender", "Sender's public key")}
      <div class="button-row"><button id="decrypt" type="button" disabled>Decrypt and verify</button></div>
      <label for="decrypted-message">Decrypted message</label>
      <output id="decrypted-message">Nothing decrypted yet</output>
    </section>
  </main>
  <dialog id="vault-confirmation" aria-labelledby="confirmation-title" aria-describedby="confirmation-message">
    <h2 id="confirmation-title"></h2>
    <div id="confirmation-message"></div>
    <form method="dialog" class="confirmation-actions">
      <button class="secondary-button" value="cancel" autofocus>Cancel</button>
      <button id="confirm-vault-action" class="danger-button" value="confirm"></button>
    </form>
  </dialog>
`;

const vaultForm = getElement<HTMLFormElement>("vault-form");
const vaultActionButton = getElement<HTMLButtonElement>("vault-action");
const identityFieldsGroup = getElement<HTMLDivElement>("identity-fields");
const identityNameInput = getElement<HTMLInputElement>("identity-name");
const identityEmailInput = getElement<HTMLInputElement>("identity-email");
const passphraseField = getElement<HTMLDivElement>("passphrase-field");
const vaultPassphraseInput = getElement<HTMLInputElement>("vault-passphrase");
const identitySummary = getElement<HTMLDivElement>("identity-summary");
const identityUserId = getElement<HTMLParagraphElement>("identity-user-id");
const identityFingerprint = getElement<HTMLElement>("identity-fingerprint");
const copyIdentityKeyButton = getElement<HTMLButtonElement>("copy-identity-key");
const rotateKeyForm = getElement<HTMLFormElement>("rotate-key-form");
const rotateKeyButton = getElement<HTMLButtonElement>("rotate-key");
const rotatePassphraseInput = getElement<HTMLInputElement>("rotate-passphrase");
const extraRecipientsInput = getElement<HTMLInputElement>("extra-recipients");
const downloadBackupForm = getElement<HTMLFormElement>("download-backup-form");
const backupPassphraseInput = getElement<HTMLInputElement>("backup-passphrase");
const restoreBackupForm = getElement<HTMLFormElement>("restore-backup-form");
const restoreFileInput = getElement<HTMLInputElement>("restore-file");
const restorePassphraseInput = getElement<HTMLInputElement>("restore-passphrase");
const exportKeyForm = getElement<HTMLFormElement>("export-key-form");
const exportPassphraseInput = getElement<HTMLInputElement>("export-passphrase");
const importKeyForm = getElement<HTMLFormElement>("import-key-form");
const importKeyTextInput = getElement<HTMLTextAreaElement>("import-key-text");
const importKeyPassphraseInput = getElement<HTMLInputElement>("import-key-passphrase");
const importVaultPassphraseInput = getElement<HTMLInputElement>("import-vault-passphrase");
const backupControls = [
  backupPassphraseInput, getElement<HTMLButtonElement>("download-backup"), restoreFileInput, restorePassphraseInput, getElement<HTMLButtonElement>("restore-backup"),
  exportPassphraseInput, getElement<HTMLButtonElement>("export-key"),
  importKeyTextInput, importKeyPassphraseInput, importVaultPassphraseInput, getElement<HTMLButtonElement>("import-key")
];
const changePassphraseForm = getElement<HTMLFormElement>("change-passphrase-form");
const changePassphraseButton = getElement<HTMLButtonElement>("change-passphrase");
const currentPassphraseInput = getElement<HTMLInputElement>("current-passphrase");
const changedPassphraseInput = getElement<HTMLInputElement>("changed-passphrase");
const confirmPassphraseInput = getElement<HTMLInputElement>("confirm-passphrase");
const replaceVaultForm = getElement<HTMLFormElement>("replace-vault-form");
const replaceVaultButton = getElement<HTMLButtonElement>("replace-vault");
const replaceNameInput = getElement<HTMLInputElement>("replace-name");
const replaceEmailInput = getElement<HTMLInputElement>("replace-email");
const newVaultPassphraseInput = getElement<HTMLInputElement>("new-vault-passphrase");
const generateKeysButton = getElement<HTMLButtonElement>("generate-keys");
const deleteVaultButton = getElement<HTMLButtonElement>("delete-vault");
const encryptButton = getElement<HTMLButtonElement>("encrypt");
const decryptButton = getElement<HTMLButtonElement>("decrypt");
const copyPackageButton = getElement<HTMLButtonElement>("copy-package");
const plaintextInput = getElement<HTMLTextAreaElement>("plaintext");
const encryptedPackageInput = getElement<HTMLTextAreaElement>("encrypted-package");
const messageRecipients = getElement<HTMLElement>("message-recipients");
const decryptedMessageOutput = getElement<HTMLOutputElement>("decrypted-message");
const operationStatus = getElement<HTMLParagraphElement>("operation-status");
const vaultStatus = getElement<HTMLSpanElement>("vault-status");
const confirmationDialog = getElement<HTMLDialogElement>("vault-confirmation");
const confirmationTitle = getElement<HTMLHeadingElement>("confirmation-title");
const confirmationMessage = getElement<HTMLDivElement>("confirmation-message");
const confirmVaultActionButton = getElement<HTMLButtonElement>("confirm-vault-action");

const restoreLink = getElement<HTMLButtonElement>("go-to-restore");
const contactsSection = getElement<HTMLElement>("contacts-section");
const addContactButton = getElement<HTMLButtonElement>("add-contact");
const toolsLink = getElement<HTMLButtonElement>("go-to-tools");
const setupNext = getElement<HTMLParagraphElement>("setup-next");
const setupNextAction = getElement<HTMLButtonElement>("setup-next-action");

/** The page shows one of these at a time. */
const views = {
  home: getElement<HTMLElement>("home-view"),
  contact: getElement<HTMLElement>("contact-view"),
  settings: getElement<HTMLElement>("settings-view"),
  tools: getElement<HTMLElement>("tools-view")
};
type View = keyof typeof views;
let currentView: View = "home";

const cards = (["recipient", "sender"] as const).map((slot) => ({
  slot,
  keyInput: getElement<HTMLTextAreaElement>(`${slot}-public-key`),
  copyButton: getElement<HTMLButtonElement>(`copy-${slot}-key`),
  importButton: getElement<HTMLButtonElement>(`import-${slot}-key`),
  verifyCheckbox: getElement<HTMLInputElement>(`verify-${slot}-key`),
  fingerprint: getElement<HTMLElement>(`${slot}-fingerprint`),
  trustStatus: getElement<HTMLSpanElement>(`${slot}-trust-status`)
}));

const contactController = new ContactController(session, {
  run: runOperation,
  changed: () => {
    decryptedMessageOutput.textContent = "Nothing decrypted yet";
    renderTrust();
    renderControls();
  },
  status: setStatus,
  confirm: confirmAction,
  open: () => showView("contact"),
  close: () => {
    if (currentView === "contact") showView("home");
  }
});

const recovery = new RecoveryPanel({
  run: runOperation,
  status: setStatus,
  confirm: confirmAction,
  download: (filename, text) => downloadText(filename, text, "application/json"),
  savedVault: () => savedVault,
  whileUnlocked,
  storeVault,
  focusVaultControl,
  renderControls
});

vaultForm.addEventListener("submit", async (event) => {
  event.preventDefault();
  if (isBusy) return;
  const { mode } = getVaultView(savedVault !== undefined, session.source);
  if (mode === "unlocked" || mode === "temporary") {
    clearActiveKeys();
    setStatus(mode === "unlocked" ? "Vault locked." : "Temporary identity cleared.");
    focusVaultControl();
    return;
  }
  if (!storageReady) return;
  if (mode === "setup") {
    await createAndSaveVault(identityNameInput, identityEmailInput, vaultPassphraseInput);
    return;
  }
  await runOperation("Unlocking vault...", async () => {
    const attempt = await getSessionBridge().beginUnlock();
    const vault = await loadIdentityVault();
    savedVault = vault;
    if (vault === undefined) throw new Error("No saved identity was found in this browser.");
    const identity = await unlockIdentityVault(vault, vaultPassphraseInput.value);
    const { validity } = identity.publicKey;
    await shareAndActivate(identity, attempt, vault);
    setStatus(validity === "valid"
      ? "Vault unlocked."
      : "Vault unlocked, but your key has expired or was revoked. You can still read earlier mail; rotate your key to send again.");
    focusVaultControl();
  });
});

replaceVaultForm.addEventListener("submit", async (event) => {
  event.preventDefault();
  if (isBusy || !storageReady) return;
  await createAndSaveVault(replaceNameInput, replaceEmailInput, newVaultPassphraseInput);
});

downloadBackupForm.addEventListener("submit", async (event) => {
  event.preventDefault();
  if (isBusy || !storageReady) return;
  let wrongPassphrase = false;
  await runOperation("Preparing backup...", async () => {
    const vault = await loadIdentityVault();
    if (vault === undefined) throw new Error("No saved identity was found in this browser.");
    const { damaged, ...contacts } = await contactController.backups.exportBackup();
    let backup: string;
    try {
      backup = await createIdentityBackup(vault, backupPassphraseInput.value, contacts);
    } catch (error) {
      wrongPassphrase = error instanceof IdentityVaultUnlockError;
      throw error;
    }
    downloadText(`gmail-e2ee-backup-${(vault as IdentityVault).fingerprint.slice(-8)}.json`, backup, "application/json");
    guideMemory.setBackedUp((vault as IdentityVault).fingerprint);
    setStatus(`Backup downloaded with your identity and ${countContacts(contacts.contacts.length)}. It opens only with your vault passphrase, so keep both.` +
      (damaged ? ` Left out because damaged: ${countContacts(damaged)}.` : ""));
  });
  if (wrongPassphrase) showPassphraseProblem(backupPassphraseInput, "This passphrase does not open your vault. No backup was made.");
});

restoreBackupForm.addEventListener("submit", async (event) => {
  event.preventDefault();
  const file = restoreFileInput.files?.[0];
  if (isBusy || !storageReady || !file) return;
  const replaces = savedVault;
  if (replaces !== undefined && !await confirmVaultAction("replace")) return;
  await runOperation("Restoring backup...", async () => {
    const attempt = await getSessionBridge().beginUnlock();
    // The backup must open with its passphrase before it may replace anything.
    const restored = await restoreIdentityBackup(await file.text(), restorePassphraseInput.value);
    let contacts: PreparedRestore | undefined;
    let unreadable = 0;
    try {
      if (restored.contacts !== undefined) {
        const backup = await readContactBackup(restored.contacts);
        unreadable = backup.unreadable;
        contacts = await contactController.backups.prepareRestore(backup);
        const { added, withdrawn, updated } = contacts.plan;
        if ((added.length || withdrawn.length || updated.length) &&
            !await confirmAction("Restore contacts too?", describeContactRestore(contacts.plan, restored.exportedAt!), "Restore")) {
          releaseIdentity(restored.identity);
          setStatus("Nothing was restored.");
          return;
        }
      }
    } catch (error) {
      releaseIdentity(restored.identity);
      throw error;
    }
    let contactResult = "";
    const restoreContacts = async () => {
      if (!contacts) {
        contactResult = "This older backup holds no contacts, so the contacts saved here were not changed.";
        return;
      }
      try {
        await contactController.backups.restore(contacts);
        contactResult = summarizeContactRestore(contacts.plan, unreadable);
      } catch (error) {
        contactResult = `The contacts were not restored: ${formatError(error)} Restore the backup again to add them.`;
      }
    };
    try {
      await storeAndActivate(restored, replaces, attempt, restoreContacts);
    } catch (error) {
      // Set only once the identity is saved, so a lock at that moment does not hide what happened to the contacts.
      if (!contactResult) throw error;
      await contactController.refresh();
      throw new Error(`${formatError(error)} ${contactResult}`);
    }
    restoreFileInput.value = "";
    guideMemory.setBackedUp(restored.vault.fingerprint);
    await contactController.refresh();
    setStatus(`Backup restored and unlocked. ${contactResult}`);
    focusVaultControl();
  });
});

exportKeyForm.addEventListener("submit", async (event) => {
  event.preventDefault();
  if (isBusy || !session.identity) return;
  const { email } = session.identity.publicKey.primaryUser;
  await runOperation("Exporting private key...", async () => {
    const armored = await whileUnlocked((identity) => exportPrivateKey(identity, exportPassphraseInput.value));
    downloadText(`${email}-private-key.asc`, armored, "application/pgp-keys");
    setStatus("Private key exported. Other OpenPGP apps can import it with the passphrase you just set.");
  });
});

importKeyForm.addEventListener("submit", async (event) => {
  event.preventDefault();
  if (isBusy || !storageReady) return;
  const replaces = savedVault;
  if (replaces !== undefined && !await confirmVaultAction("replace")) return;
  await runOperation("Importing private key...", async () => {
    const attempt = await getSessionBridge().beginUnlock();
    const imported = await importPrivateKey(
      importKeyTextInput.value, importKeyPassphraseInput.value, importVaultPassphraseInput.value
    );
    await storeAndActivate(imported, replaces, attempt);
    setStatus("Key imported, sealed in a new vault, and unlocked.");
    focusVaultControl();
  });
});

generateKeysButton.addEventListener("click", async () => {
  await runOperation("Generating temporary identity...", async () => {
    activateIdentity(await createTemporaryIdentity(TEMPORARY_IDENTITY), "ephemeral");
    setStatus("Temporary identity ready. It is not saved.");
    focusVaultControl();
  });
});

deleteVaultButton.addEventListener("click", async () => {
  const deletes = savedVault;
  if (isBusy || deletes === undefined || !await confirmVaultAction("delete")) return;
  await runOperation("Deleting vault...", async () => {
    await orRefreshSavedVault(deleteIdentityVault(deletes));
    await getSessionBridge().clear();
    savedVault = undefined;
    if (session.source === "vault") clearActiveKeys();
    setStatus("Saved identity deleted.");
    focusVaultControl();
  });
});

encryptButton.addEventListener("click", async () => {
  if (!session.canEncrypt) return;
  await runOperation("Signing and encrypting...", async () => {
    const contactsBefore = contactChanges;
    const { armored, extras } = await whileUnlocked(async (identity) => {
      await contactController.checkBeforeUse("recipient");
      const selected = contactController.selectedRecipient();
      if (!session.canEncrypt || !selected) throw new Error("Verify the current recipient key before encryption.");
      // Extra recipients are looked up by address and must all be verified saved contacts.
      // If any is not, nothing is encrypted: leaving someone out silently would be worse.
      const resolved = await resolveRecipients(
        contactController.lookup, parseAddressList(extraRecipientsInput.value), identity.publicKey
      );
      if (resolved.problems.length) {
        throw new Error(`Cannot encrypt. ${resolved.problems.map(describeRecipientProblem).join(" ")}`);
      }
      const recipients = [selected, ...resolved.ready];
      const encrypted = await encryptMessage(plaintextInput.value, recipients.map(({ key }) => key), identity.privateKey);
      if (session.source === "vault") await rememberSentMessage(contactController.lookup, encrypted, identity);
      // Another window may have withdrawn a verification while this was encrypting.
      await assertRecipientsUnchanged(contactController.lookup, recipients);
      return { armored: encrypted, extras: resolved.ready };
    });
    assertContactsUnchanged(contactsBefore);
    extraRecipientLabels = new Map(extras.flatMap((recipient) =>
      getKeyIds(recipient.key).map((id): [string, string] => [id, recipient.email])));
    encryptedPackageInput.value = armored;
    decryptedMessageOutput.textContent = "Nothing decrypted yet";
    const count = await renderMessageRecipients();
    setStatus(count <= 1
      ? "Signed and encrypted to yourself."
      : `Signed and encrypted to ${count - 1} recipient${count === 2 ? "" : "s"} and to yourself.`);
  });
});

rotateKeyForm.addEventListener("submit", async (event) => {
  event.preventDefault();
  if (isBusy || !storageReady || session.source !== "vault") return;
  const recoveryCode = recovery.readRenewalCode();
  if (recoveryCode === false) return;
  const replaces = savedVault;
  let wrongCode = false;
  const dropOldestRetiredKey = (session.identity?.retiredKeys.length ?? 0) >= IDENTITY_VAULT_MAX_RETIRED_KEYS;
  if (!await confirmAction("Rotate key?", dropOldestRetiredKey
    ? `This vault already keeps ${IDENTITY_VAULT_MAX_RETIRED_KEYS} earlier keys. Rotating again permanently removes the oldest, and mail encrypted to it can no longer be read. Download a backup first if you may need it.`
    : "A new key replaces your current one. Your old key is kept so mail sent to you stays readable, but contacts must get and verify your new public key. Mail you signed yourself opens afterwards only if you wrote or opened it in this browser before.",
    "Rotate key")) return;
  if (session.source !== "vault") {
    setStatus("Your vault was locked meanwhile, so the key was not rotated.");
    return;
  }
  await runOperation("Rotating key...", async () => {
    const attempt = await getSessionBridge().beginUnlock();
    const vault = await loadIdentityVault();
    if (vault === undefined) throw new Error("No saved identity was found in this browser.");
    const passphrase = rotatePassphraseInput.value;
    const renew = recoveryCode && await recovery.renew(recoveryCode).catch((error: unknown) => {
      wrongCode = error instanceof RecoveryCodeError;
      throw error;
    });
    const rotated = await rotateIdentityVault(vault, passphrase, { dropOldestRetiredKey });
    await storeAndActivate({ ...rotated, ...(renew ? { renewed: await renew(rotated.identity) } : {}) }, replaces, attempt);
    await recovery.refresh();
    setStatus(`Key rotated. Share your new public key; your old key still opens earlier mail.${
      recovery.isOutdated() ? " Your recovery code is now out of date. Replace it in Settings." : ""}`);
    focusVaultControl();
  });
  if (wrongCode) recovery.explainRenewalProblem();
});

changePassphraseForm.addEventListener("submit", async (event) => {
  event.preventDefault();
  if (isBusy || !storageReady || session.source !== "vault") return;
  // Read now, because a lock from another window empties the fields.
  const [current, changed, repeated] =
    [currentPassphraseInput, changedPassphraseInput, confirmPassphraseInput].map((input) => input.value);
  if (changed === current) {
    showPassphraseProblem(changedPassphraseInput, "Choose a passphrase that is different from the current one.");
    return;
  }
  if (changed !== repeated) {
    showPassphraseProblem(confirmPassphraseInput, "The two new passphrases are not the same.");
    return;
  }
  const replaces = savedVault;
  let wrongPassphrase = false;
  await runOperation("Changing passphrase...", async () => {
    let saved = false;
    try {
      const attempt = await getSessionBridge().beginUnlock();
      const resealed = await whileUnlocked(async () => {
        const vault = await loadIdentityVault();
        if (!isSameVault(vault, replaces)) {
          savedVault = vault;
          throw new IdentityVaultConflictError();
        }
        return changeVaultPassphrase(vault, current, changed);
      });
      await getSessionBridge().commitAndLock(attempt, async () => {
        await storeVault(resealed, replaces);
        saved = true;
        // Earlier backups need the old passphrase, so the guide asks for a new one.
        guideMemory.setBackedUp(undefined);
      });
    } catch (error) {
      if (!saved) {
        // The vault is the one shown as unlocked, so only the passphrase can be at fault.
        wrongPassphrase = error instanceof IdentityVaultUnlockError;
        const reason = wrongPassphrase ? "The current passphrase was not right." : formatError(error);
        throw new Error(`${reason} This window did not change your passphrase.`);
      }
      clearActiveKeys(false);
      setStatus("Vault passphrase changed, but other windows could not be locked. Close them, or lock them with the toolbar button.");
      return;
    }
    clearActiveKeys(false);
    // Without a shared session, another tab of the plain web page has its own copy, as with Lock.
    const locked = getSessionBridge().shared ? "everything is locked" : "this window is locked";
    setStatus(`Vault passphrase changed, and ${locked}. Unlock with the new passphrase, then download a new backup: earlier backups still need the old one.`);
  });
  // Locked now if it worked. Otherwise the emptied form is still there to try again.
  if (changePassphraseForm.hidden) focusVaultControl();
  // Next to the field, because the status line at the top of the page may be out of view.
  else if (wrongPassphrase) showPassphraseProblem(currentPassphraseInput, "This is not the current passphrase. Nothing was changed.");
  else currentPassphraseInput.focus();
});

changedPassphraseInput.addEventListener("input", () => clearPassphraseProblem(confirmPassphraseInput));

decryptButton.addEventListener("click", async () => {
  if (!session.canDecrypt) return;
  await runOperation("Decrypting and verifying...", async () => {
    // What is on screen is out of date from here on, whatever happens next.
    decryptedMessageOutput.textContent = "Nothing decrypted yet";
    const contactsBefore = contactChanges;
    try {
      const message = await whileUnlocked(async (identity) => {
        await contactController.checkBeforeUse("sender");
        if (!session.canDecrypt || !session.senderPublicKey) {
          throw new Error("Verify the current sender key before decryption.");
        }
        const read = await readMessage({
          armored: encryptedPackageInput.value, identity, signers: await contactController.expectedSigners(identity),
          history: contactController.lookup, remember: session.source === "vault"
        });
        // The sender's key may have been revoked or unverified while this was decrypting.
        await contactController.checkBeforeUse("sender");
        const signersNow = await contactController.expectedSigners(identity);
        if (!read.signers.every((signer) => signersNow.some((candidate) => isSameSigner(candidate, signer)))) {
          throw new Error("The sender's key or verification changed, so the message is not shown.");
        }
        return read;
      });
      assertContactsUnchanged(contactsBefore);
      decryptedMessageOutput.textContent = message.text || "(empty message)";
      setStatus(`${message.current ? "" : "Earlier message. "}${message.description} Key ${formatFingerprint(message.signerFingerprint)}.`);
    } catch (error) {
      decryptedMessageOutput.textContent = "Decryption failed";
      throw error;
    }
  });
});

copyPackageButton.addEventListener("click", () => void copyText(encryptedPackageInput.value, "Encrypted message copied."));

encryptedPackageInput.addEventListener("input", () => {
  decryptedMessageOutput.textContent = "Nothing decrypted yet";
  void renderMessageRecipients();
  renderControls();
});

for (const card of cards) {
  card.keyInput.addEventListener("input", () => {
    if (card.slot === "recipient") session.setRecipientKey();
    else session.setSenderKey();
    decryptedMessageOutput.textContent = "Nothing decrypted yet";
    renderTrust();
    renderControls();
  });
  card.copyButton.addEventListener("click", () => void copyText(card.keyInput.value, "Public key copied."));
  card.importButton.addEventListener("click", async () => {
    await runOperation(`Importing ${card.slot} key...`, async () => {
      await contactController.importKey(card.slot, card.keyInput.value);
      renderTrust();
    });
    card.importButton.focus();
  });
  card.verifyCheckbox.addEventListener("change", () => {
    const trust = card.slot === "recipient" ? session.recipientTrust : session.senderTrust;
    if (!trust || isBusy) return;
    const verified = card.verifyCheckbox.checked;
    void runOperation("Updating verification...", () => contactController.setVerified(card.slot, verified))
      .then(() => card.verifyCheckbox.focus());
  });
}

copyIdentityKeyButton.addEventListener("click", () => {
  if (session.identity) void copyText(session.identity.publicKey.armoredKey, "Your public key was copied. Send it to your contact, then compare fingerprints.");
});

/** Shows one view. The browser's Back button returns to the one before. */
function showView(view: View, remember = true): void {
  if (view === currentView) return;
  views[currentView].querySelectorAll("details").forEach((details) => { details.open = false; });
  clearSecretInputs();
  // A recovery code that was shown but not confirmed is of no use, and should not wait off screen.
  recovery.reset();
  currentView = view;
  for (const name of Object.keys(views) as View[]) views[name].hidden = name !== view;
  if (remember) history.pushState({ view }, "");
  renderControls();
  window.scrollTo(0, 0);
  views[view].querySelector("h1")?.focus({ preventScroll: true });
}

/** Goes to another view because the user asked to. The last result was about something else. */
function navigate(view: View, remember = true): void {
  if (isBusy) return;
  setStatus("");
  showView(view, remember);
}

window.addEventListener("popstate", (event) => {
  // Nothing may change under a question or an operation that is still open.
  if (isBusy || confirmationDialog.open) return;
  const view = (event.state as { view?: unknown } | null)?.view;
  navigate(typeof view === "string" && Object.hasOwn(views, view) ? view as View : "home", false);
});
for (const button of document.querySelectorAll<HTMLButtonElement>(".back")) {
  button.addEventListener("click", () => navigate("home"));
}

/** Opens one of the settings and puts the user at its first field. */
function openSetting(field: HTMLElement): void {
  navigate("settings");
  const setting = field.closest("details");
  if (setting) setting.open = true;
  field.focus();
}

async function startNewContact(): Promise<void> {
  if (isBusy) return;
  await contactController.startNewContact();
  showView("contact");
  getElement("recipient-public-key").focus();
}

getElement("go-to-settings").addEventListener("click", () => navigate("settings"));
toolsLink.addEventListener("click", () => navigate("tools"));
restoreLink.addEventListener("click", () => openSetting(restoreFileInput));
addContactButton.addEventListener("click", () => void startNewContact());
setupNextAction.addEventListener("click", () => {
  if (isBusy) return;
  const step = setupNext.dataset.step as GuideStep | "ready";
  if (step === "backup") openSetting(backupPassphraseInput);
  else if (step === "recovery") openSetting(getElement("recovery-passphrase"));
  else if (step === "contact") void startNewContact();
  else if (step === "verify") void contactController.showFirstUnverified();
  else {
    guideMemory.hidden = true;
    renderNextStep();
    addContactButton.focus();
  }
});

async function createAndSaveVault(name: HTMLInputElement, email: HTMLInputElement, passphrase: HTMLInputElement): Promise<void> {
  const replaces = savedVault;
  if (replaces !== undefined && !await confirmVaultAction("replace")) return;
  await runOperation("Creating identity and encrypted vault...", async () => {
    const attempt = await getSessionBridge().beginUnlock();
    const created = await createIdentityVault({ name: name.value, email: email.value }, passphrase.value);
    await storeAndActivate(created, replaces, attempt);
    name.value = "";
    email.value = "";
    setStatus("Identity saved and unlocked. Share your public key and fingerprint with contacts.");
    focusVaultControl();
  });
}

/**
 * Saves a new vault over `replaces`, then shares its identity unless the user locked since
 * `attempt`. `afterSaving` runs in between, and must not fail.
 */
async function storeAndActivate(
  { vault, identity, renewed }: { vault: IdentityVault; identity: UnlockedIdentity; renewed?: { copy: RecoveryCopy; replaces: unknown } },
  replaces: unknown,
  attempt: UnlockAttempt,
  afterSaving?: () => Promise<void>
): Promise<void> {
  try {
    await storeVault(vault, replaces, renewed);
    // Before unlocking, so that a lock in another window cannot get in the way of it.
    await afterSaving?.();
  } catch (error) {
    releaseIdentity(identity);
    throw error;
  }
  try {
    await shareAndActivate(identity, attempt, vault);
  } catch (error) {
    if (!(error instanceof LockedMeanwhileError)) throw error;
    // The identity it replaced must not stay usable here either.
    lockHere();
    throw new Error("Your identity is saved. Gmail E2EE was locked in another window meanwhile, so unlock it to continue.");
  }
}

/** Shares an identity from `vault` with the app's other pages, and makes it active here only if that succeeded. */
async function shareAndActivate(identity: UnlockedIdentity, attempt: UnlockAttempt, vault: unknown): Promise<void> {
  const locksBefore = locksSeen;
  try {
    await getSessionBridge().save(identity, attempt, async () => {
      // Unlocking takes a moment. Never share an identity that was replaced or deleted meanwhile.
      const current = await loadIdentityVault();
      if (isSameVault(vault, current)) return;
      savedVault = current;
      throw new IdentityVaultConflictError();
    });
    if (locksSeen !== locksBefore) throw new LockedMeanwhileError();
  } catch (error) {
    releaseIdentity(identity);
    throw error;
  }
  activateIdentity(identity, "vault");
}

/** Saves a vault over `replaces`: the one that was saved when the user agreed to replace it. */
async function storeVault(vault: IdentityVault, replaces: unknown, renewed?: { copy: RecoveryCopy; replaces: unknown }): Promise<void> {
  await orRefreshSavedVault(saveIdentityVault(vault, replaces, undefined, renewed));
  savedVault = vault;
}

/** After a refused write, picks up what is really saved, so the controls describe that. */
async function orRefreshSavedVault(write: Promise<void>): Promise<void> {
  try {
    await write;
  } catch (error) {
    savedVault = await loadIdentityVault().catch(() => savedVault);
    throw error;
  }
}

function countContacts(count: number): string {
  return `${count} contact${count === 1 ? "" : "s"}`;
}

/** Characters that change the direction of text could make it read as something else. */
function withoutDirectionMarks(text: string): string {
  return text.replace(/[\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069]/g, "\ufffd");
}

/**
 * For one line of text, at most ten. Only addresses, because they cannot contain a space or a
 * second @. A name can hold anything, including what looks like the next contact.
 */
function listAddresses(contacts: Contact[]): string {
  const addresses = contacts.slice(0, 10).map(({ email }) => withoutDirectionMarks(email));
  if (contacts.length > addresses.length) addresses.push(`and ${contacts.length - addresses.length} more`);
  return addresses.join(", ");
}

/** A sentence, then every contact it is about as an item of its own, so that a name cannot pass for another contact. */
function describeContacts(sentence: string, contacts: Contact[], advice = ""): HTMLElement[] {
  if (!contacts.length) return [];
  const list = document.createElement("ul");
  list.className = "contact-names";
  for (const contact of contacts) {
    const item = document.createElement("li");
    for (const part of ["name", "email"] as const) {
      const element = document.createElement("bdi");
      element.className = `contact-${part}`;
      element.textContent = withoutDirectionMarks(contact[part]);
      item.append(element);
    }
    list.append(item);
  }
  return [paragraph(`${sentence} (${contacts.length}):`), list, ...(advice ? [paragraph(advice)] : [])];
}

function paragraph(text: string): HTMLParagraphElement {
  const element = document.createElement("p");
  element.textContent = text;
  return element;
}

/** What the user agrees to. Every contact that will be trusted because of the backup is counted here. */
function describeContactRestore({ added, withdrawn, updated, different }: ContactRestorePlan, exportedAt: string): HTMLElement[] {
  const verified = added.filter((contact) => contact.key.status === "verified");
  const cancelled = added.filter((contact) => contact.key.status === "revoked");
  const others = added.filter((contact) => !verified.includes(contact) && !cancelled.includes(contact));
  return [
    paragraph(`This backup was made on ${new Date(exportedAt).toLocaleString()}.`),
    ...describeContacts("These contacts will be added and trusted as verified", verified, "Cancel if you have stopped trusting any of them since."),
    ...describeContacts("Added, but not trusted, because the owner withdrew the key or this address", cancelled),
    ...describeContacts("Added without verification", others),
    ...describeContacts("No longer trusted as before, because of what the backup knows", withdrawn),
    ...describeContacts("The owner has cancelled part of the key saved here, so it is updated from the backup", updated, "The fingerprint and verification stay the same."),
    ...describeContacts("Different in the backup, and kept as saved here", different)
  ];
}

function summarizeContactRestore({ added, withdrawn, updated, different }: ContactRestorePlan, unreadable: number): string {
  return [
    `${countContacts(added.length)} added.`,
    withdrawn.length && `Trust reduced for ${listAddresses(withdrawn)}.`,
    updated.length && `Key updated, because its owner cancelled part of it: ${listAddresses(updated)}.`,
    different.length && `Different in the backup, and kept as saved here: ${listAddresses(different)}.`,
    unreadable && `Left out because damaged: ${countContacts(unreadable)}.`
  ].filter(Boolean).join(" ");
}

function confirmVaultAction(action: "replace" | "delete"): Promise<boolean> {
  const label = action === "replace" ? "Replace vault" : "Delete vault";
  return confirmAction(`${label}?`, action === "replace"
    ? "Your saved private key will be replaced. Messages encrypted to it can no longer be read." + recovery.replacementNote()
    : "Your encrypted identity will be deleted from this browser. Messages encrypted to it can no longer be read." +
      (recovery.isOn() ? " Its recovery copy is deleted too." : ""), label);
}

function confirmAction(title: string, message: string | HTMLElement[], label = "Delete contact"): Promise<boolean> {
  if (confirmationDialog.open) return Promise.resolve(false);
  confirmationTitle.textContent = title;
  confirmationMessage.replaceChildren(...(typeof message === "string" ? [paragraph(message)] : message));
  confirmVaultActionButton.textContent = label;
  confirmationDialog.returnValue = "cancel";
  return new Promise((resolve) => {
    confirmationDialog.addEventListener("close", () => {
      if (confirmationDialog.returnValue !== "confirm") clearSecretInputs();
      resolve(confirmationDialog.returnValue === "confirm");
    }, { once: true });
    confirmationDialog.showModal();
    confirmationMessage.scrollTop = 0;
  });
}

/**
 * Makes an identity active on this page. A saved identity has been shared with the app's
 * other pages first; a temporary one never is, and locks them.
 */
function activateIdentity(identity: UnlockedIdentity, source: ActiveKeySource): void {
  session.activate(identity, source);
  recovery.reset();
  if (source === "ephemeral") {
    void getSessionBridge().clear().catch(() => setStatus("Temporary identity ready, but other windows could not be locked."));
  }
  // The draft belongs to whoever wrote it. Rotating a key does not change who that is.
  if (draftWriter && !hasOwnKey(identity, draftWriter)) clearDraft();
  draftWriter = identity.publicKey.fingerprint;
  contactController.resetBindings();
  for (const card of cards) card.keyInput.value = identity.publicKey.armoredKey;
  encryptedPackageInput.value = "";
  messageRecipients.textContent = "No message";
  decryptedMessageOutput.textContent = "Nothing decrypted yet";
  renderTrust();
  renderControls();
}

function clearDraft(): void {
  draftWriter = undefined;
  plaintextInput.value = "";
  extraRecipientsInput.value = "";
  extraRecipientLabels = new Map();
}

function clearActiveKeys(share = true): void {
  session.clear();
  if (share) void getSessionBridge().clear().catch(() => setStatus("Locked here, but other windows could not be updated."));
  contactController.resetBindings();
  clearDraft();
  encryptedPackageInput.value = "";
  messageRecipients.textContent = "No message";
  decryptedMessageOutput.textContent = "Nothing decrypted yet";
  for (const card of cards) card.keyInput.value = "";
  recovery.reset();
  clearSecretInputs();
  document.querySelectorAll<HTMLDetailsElement>("details").forEach((details) => { details.open = false; });
  showView("home");
  renderTrust();
  renderControls();
}

/** Locks this window because the shared identity is locked. Runs at once, even during an operation. */
function lockHere(): void {
  if (session.source !== "vault") return;
  generation += 1;
  clearActiveKeys(false);
  setStatus("Locked from another window.");
}

/** Shows who a message is encrypted to and returns how many keys that is. */
async function renderMessageRecipients(): Promise<number> {
  const armored = encryptedPackageInput.value.trim();
  if (!armored) {
    messageRecipients.textContent = "No message";
    return 0;
  }
  try {
    const ids = await getMessageRecipientKeyIds(armored);
    const own = session.identity ? getKeyIds(session.identity.publicKey.key) : [];
    const recipient = session.recipientPublicKey ? getKeyIds(session.recipientPublicKey) : [];
    messageRecipients.textContent = ids.map((id) => own.includes(id)
      ? `${id} (you)`
      : recipient.includes(id)
        ? `${id} (recipient)`
        : `${id} (${extraRecipientLabels.get(id) ?? "unknown key"})`).join(", ") || "No public-key recipients";
    return ids.length;
  } catch {
    messageRecipients.textContent = "Not a readable OpenPGP message";
    return 0;
  }
}

function renderControls(): void {
  const view = getVaultView(savedVault !== undefined, session.source);
  vaultStatus.textContent = storageReady || session.source ? view.badge : "Storage unavailable";
  vaultStatus.dataset.mode = view.mode;
  vaultActionButton.textContent = view.primaryLabel;
  vaultActionButton.disabled = isBusy || (view.needsPassphrase && !storageReady);
  // Once unlocked, the button only locks, and is within reach on every view.
  const actionPlace = getElement(view.needsPassphrase ? "vault-form-actions" : "masthead-actions");
  if (vaultActionButton.parentElement !== actionPlace) {
    if (view.needsPassphrase) actionPlace.prepend(vaultActionButton);
    else actionPlace.append(vaultActionButton);
  }
  vaultActionButton.classList.toggle("link-button", !view.needsPassphrase);
  vaultForm.hidden = !view.needsPassphrase;
  const setup = view.mode === "setup";
  getElement("home-heading").textContent = session.identity?.publicKey.primaryUser.name ||
    (setup ? "Create your identity" : view.mode === "locked" ? "Unlock your identity" : "Your identity");
  for (const id of ["setup-intro", "passphrase-hint", "data-notice"]) getElement(id).hidden = !setup;
  restoreLink.hidden = !setup;
  // Nothing to show there until there is an identity, unless contacts are saved or cannot be read.
  contactsSection.hidden = toolsLink.hidden = storageReady && setup && contactController.isEmpty;
  addContactButton.disabled = isBusy;
  identityFieldsGroup.hidden = !view.needsIdentityDetails;
  identityNameInput.disabled = isBusy || !view.needsIdentityDetails || !storageReady;
  identityEmailInput.disabled = identityNameInput.disabled;
  passphraseField.hidden = !view.needsPassphrase;
  if (!view.needsPassphrase) clearPassphraseProblem(vaultPassphraseInput);
  vaultPassphraseInput.disabled = isBusy || !view.needsPassphrase || !storageReady;
  vaultPassphraseInput.autocomplete = view.mode === "locked" ? "current-password" : "new-password";
  identitySummary.hidden = !session.identity;
  if (session.identity) {
    const user = session.identity.publicKey.primaryUser;
    identityUserId.textContent = user.email;
    identityFingerprint.textContent = formatFingerprint(session.identity.publicKey.fingerprint);
  }
  copyIdentityKeyButton.disabled = isBusy || !session.identity;
  generateKeysButton.hidden = !view.canUseTemporaryKeys;
  generateKeysButton.disabled = isBusy;
  deleteVaultButton.hidden = !view.canDeleteVault;
  deleteVaultButton.disabled = isBusy || !storageReady;
  downloadBackupForm.hidden = savedVault === undefined;
  exportKeyForm.hidden = !session.identity;
  for (const control of backupControls) control.disabled = isBusy || !storageReady;
  changePassphraseForm.hidden = !view.canChangePassphrase;
  changePassphraseButton.disabled = isBusy || !storageReady;
  for (const input of [currentPassphraseInput, changedPassphraseInput, confirmPassphraseInput]) {
    input.disabled = isBusy || changePassphraseForm.hidden || !storageReady;
  }
  rotateKeyForm.hidden = !view.canRotateKey;
  rotateKeyButton.disabled = isBusy || !storageReady;
  rotatePassphraseInput.disabled = isBusy || rotateKeyForm.hidden || !storageReady;
  recovery.render(view.mode, isBusy, storageReady);
  renderNextStep();
  replaceVaultForm.hidden = !view.canReplaceVault && !view.canCreateInAdvanced;
  replaceVaultButton.textContent = view.canReplaceVault ? "Replace vault" : "Create vault";
  replaceVaultButton.disabled = isBusy || !storageReady;
  for (const input of [replaceNameInput, replaceEmailInput, newVaultPassphraseInput]) {
    input.disabled = isBusy || replaceVaultForm.hidden || !storageReady;
  }
  encryptButton.disabled = isBusy || !session.canEncrypt;
  decryptButton.disabled = isBusy || !session.canDecrypt || !encryptedPackageInput.value.trim();
  copyPackageButton.disabled = isBusy || !encryptedPackageInput.value.trim();
  for (const card of cards) {
    const trust = card.slot === "recipient" ? session.recipientTrust : session.senderTrust;
    card.copyButton.disabled = isBusy || !card.keyInput.value.trim();
    card.importButton.disabled = isBusy || !card.keyInput.value.trim();
    // An expired or revoked key cannot be verified, but an earlier verification can still be withdrawn.
    card.verifyCheckbox.disabled = isBusy || !trust || contactController.isOwnKey(card.slot) ||
      (contactController.isUnusableKey(card.slot) && !isPublicKeyVerified(trust, trust.fingerprint));
    card.keyInput.disabled = isBusy;
  }
  plaintextInput.disabled = isBusy;
  extraRecipientsInput.disabled = isBusy;
  encryptedPackageInput.disabled = isBusy;
  app?.setAttribute("aria-busy", String(isBusy));
  contactController.setBusy(isBusy);
}

const nextSteps: Record<GuideStep | "ready", [text: string, action: string]> = {
  recovery: ["Your recovery code is out of date.", "Replace it"],
  backup: ["Next:", "download a backup"],
  contact: ["Next:", "add a contact"],
  verify: ["Next:", "compare fingerprints"],
  ready: ["In Gmail, write to a verified contact and choose Encrypt with Gmail E2EE. Subject lines and attachments are not encrypted.", "Hide"]
};

/** One line that says what to do next, and once all is set up, how to use it. */
function renderNextStep(): void {
  const { fingerprint } = (savedVault ?? {}) as Partial<IdentityVault>;
  const hasBackup = guideMemory.isBackedUp(fingerprint);
  const step = getNextStep({ recoveryOutdated: recovery.isOutdated(), hasBackup, ...contactController.counts }) ?? "ready";
  const backupState = getElement("backup-state");
  backupState.textContent = hasBackup ? "" : "Not done yet";
  setupNext.hidden = !storageReady || session.source !== "vault" || (step === "ready" && guideMemory.hidden);
  setupNext.dataset.step = step;
  getElement("setup-next-text").textContent = nextSteps[step][0];
  setupNextAction.textContent = nextSteps[step][1];
  setupNextAction.disabled = isBusy;
}

function renderTrust(): void {
  for (const card of cards) {
    const recipient = card.slot === "recipient";
    const fingerprint = recipient ? session.recipientFingerprint : session.senderFingerprint;
    const verified = isPublicKeyVerified(recipient ? session.recipientTrust : session.senderTrust, fingerprint);
    card.fingerprint.textContent = fingerprint ? formatFingerprint(fingerprint) : "No key loaded";
    card.trustStatus.textContent = contactController.statusLabel(card.slot, verified);
    card.trustStatus.classList.toggle("is-verified", verified);
    card.verifyCheckbox.checked = verified;
  }
}

async function runOperation(message: string, action: () => Promise<void>): Promise<void> {
  if (isBusy) return;
  isBusy = true;
  renderControls();
  setStatus(message);
  try {
    await action();
  } catch (error) {
    setStatus(formatError(error), true);
  } finally {
    clearSecretInputs();
    // The saved vault may be another one now, and its recovery copy with it.
    await recovery.refresh();
    isBusy = false;
    renderControls();
    if (pending.identity) void syncSharedIdentity();
    if (pending.contacts) void refreshContacts();
  }
}

/** Clears every passphrase and recovery code field and any pasted private key. */
function clearSecretInputs(): void {
  document.querySelectorAll<HTMLInputElement>('input[type="password"], .recovery-code-input').forEach((input) => {
    input.value = "";
    clearPassphraseProblem(input);
  });
  importKeyTextInput.value = "";
}

function downloadText(filename: string, text: string, type: string): void {
  const url = URL.createObjectURL(new Blob([text], { type }));
  const link = document.createElement("a");
  link.href = url;
  link.download = filename;
  document.body.append(link);
  link.click();
  link.remove();
  URL.revokeObjectURL(url);
}

function focusVaultControl(): void {
  showView("home");
  // Focus after the operation has re-enabled its controls.
  requestAnimationFrame(() => {
    if (!identityNameInput.disabled) identityNameInput.focus();
    else if (!vaultPassphraseInput.disabled) vaultPassphraseInput.focus();
    else vaultActionButton.focus();
  });
}

async function copyText(value: string, success: string): Promise<void> {
  try {
    await navigator.clipboard.writeText(value);
    setStatus(success);
  } catch {
    setStatus("Unable to copy. Select and copy the text manually.");
  }
}

function setStatus(message: string, failed = false): void {
  operationStatus.textContent = message;
  operationStatus.dataset.mode = failed ? "error" : "";
}

function formatError(error: unknown): string {
  return error instanceof Error ? error.message : "Unexpected error.";
}

function getElement<T extends HTMLElement>(id: string): T {
  const element = document.getElementById(id);
  if (!element) throw new Error(`Element "${id}" was not found.`);
  return element as T;
}

async function initializeVault(): Promise<void> {
  try {
    savedVault = await loadIdentityVault();
    await recovery.refresh();
    storageReady = true;
  } catch (error) {
    setStatus(formatError(error));
  }
  renderControls();
  await syncSharedIdentity();
}

/** Subscribed before anything is read, so no lock can fall between the first check and the listener. */
function followOtherWindows(): void {
  getSessionBridge().subscribe((change: SessionChange) => {
    if (change.locked) {
      locksSeen += 1;
      generation += 1;
      lockHere();
    } else if (!change.sameKeys && change.fingerprint !== session.ownFingerprint) {
      generation += 1;
    }
    void syncSharedIdentity();
  });
  getSessionBridge().subscribeContacts(() => {
    contactChanges += 1;
    // Whoever this was attributed to may no longer be verified.
    if (decryptedMessageOutput.textContent !== "Nothing decrypted yet") {
      decryptedMessageOutput.textContent = "Nothing decrypted yet";
      setStatus("Saved contacts changed in another window. Decrypt the message again to check its sender.");
    }
    void refreshContacts();
  });
}

async function refreshContacts(): Promise<void> {
  pending.contacts = isBusy;
  if (isBusy) return;
  await contactController.refresh().catch((error: unknown) => setStatus(formatError(error)));
}

function assertContactsUnchanged(changesBefore: number): void {
  if (contactChanges !== changesBefore) {
    throw new Error("Saved contacts changed in another window meanwhile, so the result was discarded. Try again.");
  }
}

class IdentityChangedError extends Error {
  constructor() {
    super("Your identity was locked or changed in another window, so the result was discarded.");
    this.name = "IdentityChangedError";
  }
}

/**
 * Runs work that uses the active identity. A saved identity must still be unlocked for the
 * whole app both before the work starts and once it ends; otherwise its result is discarded.
 */
async function whileUnlocked<T>(work: (identity: UnlockedIdentity) => Promise<T>): Promise<T> {
  const { identity, source } = session;
  if (!identity) throw new Error("Unlock your identity first.");
  const started = generation;
  const assertCurrent = async () => {
    if (source === "vault" && getSessionBridge().shared) {
      const shared = await getSessionBridge().load().catch(() => undefined);
      const same = shared?.publicKey.fingerprint === identity.publicKey.fingerprint;
      releaseIdentity(shared);
      if (!shared) lockHere();
      if (!same) throw new IdentityChangedError();
    }
    if (source === "vault") {
      // Another tab of the plain web page can replace the key without this one being told.
      const saved = await loadIdentityVault();
      if ((saved as Partial<IdentityVault> | undefined)?.fingerprint !== identity.publicKey.fingerprint) {
        savedVault = saved;
        lockHere();
        throw new IdentityChangedError();
      }
    }
    if (session.identity !== identity || (source === "vault" && generation !== started)) throw new IdentityChangedError();
  };
  await assertCurrent();
  let result: T;
  try {
    result = await work(identity);
  } catch (error) {
    // A lock wipes the key in the middle of the work, which can fail in any way.
    if (session.identity !== identity) throw new IdentityChangedError();
    throw error;
  }
  await assertCurrent();
  return result;
}

/**
 * Follows a lock or unlock made in another window of the app (for the extension: the
 * toolbar popup, or the auto-lock timer). Does nothing in the plain web page.
 */
async function syncSharedIdentity(): Promise<void> {
  const current = ++syncCount;
  pending.identity = false;
  let shared: UnlockedIdentity | undefined;
  try {
    shared = await getSessionBridge().load();
  } catch {
    // An unreadable session counts as locked.
  }
  // A lock or unlock that happened meanwhile has its own, newer call.
  if (current !== syncCount) {
    releaseIdentity(shared);
    return;
  }
  // Before anything else, and whatever else fails.
  if (!shared && getSessionBridge().shared) lockHere();
  if (isBusy) {
    pending.identity = true;
    releaseIdentity(shared);
    return;
  }
  if (storageReady) {
    // The other window may also have created, replaced or deleted the saved vault.
    const vault = await loadIdentityVault().catch(() => savedVault);
    if (current !== syncCount || isBusy) {
      pending.identity ||= isBusy;
      releaseIdentity(shared);
      return;
    }
    savedVault = vault;
    await recovery.refresh();
    if (current !== syncCount || isBusy) {
      pending.identity ||= isBusy;
      releaseIdentity(shared);
      return;
    }
  }
  const active = session.source === "vault" ? session.identity : undefined;
  if (!shared || session.source === "ephemeral" || (active && isSameIdentity(active, shared))) {
    renderControls();
    releaseIdentity(shared);
    return;
  }
  activateIdentity(shared, "vault");
  setStatus("Unlocked from another window.");
}

// Turning recovery on or off in another window changes neither the vault nor the lock.
window.addEventListener("focus", () => void recovery.refresh().then(renderControls));
followOtherWindows();
explainPassphraseProblems();
renderTrust();
void initializeVault();
void contactController.initialize().catch((error: unknown) => setStatus(formatError(error)));
