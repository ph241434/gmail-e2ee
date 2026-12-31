import "./style.css";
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
import { getGuideProgress, guideMemory, type GuideStep } from "./ui/setupGuide";
import { clearPassphraseProblem, explainPassphraseProblems, showPassphraseProblem } from "./ui/passphraseProblem";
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

function keyCard(slot: "recipient" | "sender", textLabel: string, emptyName: string): string {
  return `
    <article class="key-card">
      <div class="key-heading">
        <h3><span id="${slot}-key-name" class="key-name">${emptyName}</span><span id="${slot}-key-email"></span></h3>
        <span id="${slot}-trust-status" class="trust-status">Unverified</span>
      </div>
      <p id="${slot}-key-warning" class="key-warning" role="alert" hidden></p>
      <div id="${slot}-compare" class="compare-guide" hidden>
        <h4>Check that this key is really theirs</h4>
        <ol>
          <li>Call them or meet them. Do not ask by email, because whoever can swap a key in an email can also fake the answer.</li>
          <li>Ask them to read out their own fingerprint. In Gmail E2EE it is under <strong>Your identity</strong>.</li>
          <li>Compare every group with the fingerprint below. If anything differs, do not tick the box. Ask for their key again.</li>
        </ol>
      </div>
      <span class="fingerprint-label">Fingerprint</span>
      <code id="${slot}-fingerprint" class="fingerprint-value" aria-label="OpenPGP fingerprint">No key loaded</code>
      <label class="trust-checkbox" for="verify-${slot}-key">
        <input id="verify-${slot}-key" type="checkbox" disabled>
        <span id="${slot}-verification-label"></span>
      </label>
      <details id="${slot}-key-details" class="key-details">
        <summary>Public key and contact details</summary>
        <label for="${slot}-public-key">${textLabel}</label>
        <textarea id="${slot}-public-key" class="public-key-input" spellcheck="false" placeholder="-----BEGIN PGP PUBLIC KEY BLOCK-----"></textarea>
        <div class="button-row">
          <button id="import-${slot}-key" type="button" disabled>Import public key</button>
          <button id="copy-${slot}-key" class="secondary-button" type="button" disabled>Copy this key</button>
        </div>
        <div id="${slot}-contact-editor"></div>
      </details>
    </article>`;
}

function guideStep(step: GuideStep, title: string, text: string, actions = ""): string {
  return `
    <li id="guide-${step}" class="guide-step">
      <h3>${title}<span class="visually-hidden guide-state"></span></h3>
      <p>${text}</p>
      ${actions && `<div class="guide-actions">${actions}</div>`}
    </li>`;
}

app.innerHTML = `
  <header class="app-header">
    <div class="app-header-content">
      <div class="masthead">
        <h1>
          <svg viewBox="0 0 24 24" width="26" height="26" aria-hidden="true"><path fill="currentColor" d="M12 2a5 5 0 0 0-5 5v3H6a2 2 0 0 0-2 2v8a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2v-8a2 2 0 0 0-2-2h-1V7a5 5 0 0 0-5-5Zm-3 8V7a3 3 0 0 1 6 0v3H9Zm3 3a1.5 1.5 0 0 1 1 2.6V18h-2v-2.4a1.5 1.5 0 0 1 1-2.6Z"/></svg>
          Gmail E2EE
        </h1>
        <div class="masthead-actions">
          <button id="show-guide" class="link-button" type="button" hidden>Show setup guide</button>
          <span id="vault-status" class="status-badge" role="status">Checking vault...</span>
        </div>
      </div>
      <p id="operation-status" class="operation-status" role="status" aria-live="polite" aria-atomic="true">Ready</p>
    </div>
  </header>
  <main class="app-shell">
    <section id="setup-guide" class="panel guide" aria-labelledby="guide-heading" hidden>
      <div class="panel-heading">
        <h2 id="guide-heading">Get started</h2>
        <button id="hide-guide" class="link-button" type="button">Hide guide</button>
      </div>
      <ol id="guide-steps" class="guide-steps">
        ${guideStep("identity", "Create your identity", "Use the address you send mail from, and a passphrase you will remember.")}
        ${guideStep("backup", "Download a backup", "If this browser loses its data and you have no backup, your encrypted mail can no longer be read.",
          '<button id="guide-to-backup" type="button">Make a backup</button>')}
        ${guideStep("contact", "Add a contact", "Send each other your public keys. Email is fine for this. Then add theirs here.",
          '<button id="guide-to-contact" type="button">Add their key</button><button id="guide-copy-key" class="secondary-button" type="button">Copy my public key</button>')}
        ${guideStep("verify", "Compare fingerprints", "Call or meet your contact and compare fingerprints. Only then can you write to them.",
          '<button id="guide-to-verify" type="button">Compare now</button>')}
      </ol>
      <p id="guide-finished" class="guide-finished" hidden>You are ready. In Gmail, start a message to a verified contact and choose <strong>Encrypt with Gmail E2EE</strong>. Subject lines and attachments are not encrypted.</p>
    </section>

    <section id="identity-section" class="panel key-vault-section" aria-labelledby="identity-heading">
      <h2 id="identity-heading">Your identity</h2>
      <div id="data-notice" class="data-notice" hidden>
        <p><strong>Your data stays in this browser.</strong> Gmail E2EE keeps your name, email address, keys and contacts here. On Gmail pages it reads the sender, the recipients and encrypted messages, so that it can encrypt and decrypt. It sends nothing to the developer or to any other service.</p>
        <p>By creating, restoring or importing an identity, you agree to this.</p>
      </div>
      <form id="vault-form" class="vault-controls">
        <div id="identity-fields" class="vault-controls">${identityFields("identity")}</div>
        <div id="passphrase-field" class="passphrase-field">
          <label for="vault-passphrase">Vault passphrase</label>
          <input id="vault-passphrase" ${passphraseAttributes}>
        </div>
        <button id="vault-action" type="submit" disabled>Create identity</button>
      </form>
      <div id="setup-notes" class="setup-notes" hidden>
        <p class="form-note">The passphrase needs at least ${IDENTITY_VAULT_MIN_PASSPHRASE_LENGTH} characters. Several unrelated words work well. Nobody can reset it for you.</p>
        <p class="form-note">Used Gmail E2EE before? <button id="go-to-restore" class="link-button" type="button">Restore a backup instead</button></p>
      </div>
      <div id="identity-summary" class="identity-summary" hidden>
        <p><span id="identity-user-id" class="key-name"></span></p>
        <span class="fingerprint-label">Your fingerprint. Read it out when a contact checks your key.</span>
        <code id="identity-fingerprint" class="fingerprint-value" aria-label="Your OpenPGP fingerprint"></code>
        <div class="button-row"><button id="copy-identity-key" type="button">Copy my public key</button></div>
      </div>
      <details id="backup-options" class="advanced-options">
        <summary>Backup and import</summary>
        <div class="option">
          <h3>Download a backup</h3>
          <form id="download-backup-form" class="vault-controls" hidden>
            <div class="passphrase-field">
              <label for="backup-passphrase">Vault passphrase, to seal the backup</label>
              <input id="backup-passphrase" ${passphraseAttributes.replace("new-password", "current-password")}>
            </div>
            <button id="download-backup" class="secondary-button" type="submit">Download backup</button>
            <p class="form-note">Holds your keys and your contacts, with their verification, revocations and key history. It opens only with this passphrase.</p>
          </form>
        </div>
        <div class="option">
          <h3>Restore a backup</h3>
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
        </div>
        <div class="option">
          <h3>Export your private key</h3>
          <p class="form-note">For use in another OpenPGP app, such as GnuPG or Thunderbird. Keep the file as safe as the key itself.</p>
          <form id="export-key-form" class="vault-controls" hidden>
            <div class="passphrase-field">
              <label for="export-passphrase">New passphrase for the exported key</label>
              <input id="export-passphrase" ${passphraseAttributes}>
            </div>
            <button id="export-key" class="secondary-button" type="submit">Export private key</button>
          </form>
        </div>
        <div class="option">
          <h3>Import a private key</h3>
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
        </div>
      </details>
      <details id="advanced-key-options" class="advanced-options">
        <summary>Advanced key options</summary>
        <div class="option">
          <h3>Change passphrase</h3>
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
            <p class="form-note">Your keys, contacts and mail stay as they are, and you unlock again with the new passphrase. Backups you already have still open only with the passphrase they were made with. A forgotten passphrase cannot be recovered.</p>
          </form>
        </div>
        <div class="option">
          <h3>Rotate key</h3>
          <p class="form-note">Replaces your key with a new one and keeps the old one for reading earlier mail. Your contacts then need your new public key.</p>
          <form id="rotate-key-form" class="vault-controls" hidden>
            <div class="passphrase-field">
              <label for="rotate-passphrase">Vault passphrase, to rotate your key</label>
              <input id="rotate-passphrase" ${passphraseAttributes.replace("new-password", "current-password")}>
            </div>
            <button id="rotate-key" class="secondary-button" type="submit">Rotate key</button>
          </form>
        </div>
        <div class="option">
          <h3>Start a new identity</h3>
          <p class="form-note">Creates a new key under the name and address you enter here. A saved identity is replaced, and mail encrypted to it can no longer be read.</p>
          <form id="replace-vault-form" class="vault-controls" hidden>
            ${identityFields("replace")}
            <div class="passphrase-field">
              <label for="new-vault-passphrase">New vault passphrase</label>
              <input id="new-vault-passphrase" ${passphraseAttributes}>
            </div>
            <button id="replace-vault" type="submit">Replace vault</button>
          </form>
        </div>
        <div class="option">
          <h3>Use a temporary identity</h3>
          <p class="form-note">For trying things out. It is never saved, and is gone when you close this page.</p>
          <button id="generate-keys" class="secondary-button" type="button">Use a temporary identity</button>
        </div>
        <div class="option">
          <h3>Delete vault</h3>
          <p class="form-note">Removes your identity from this browser. Without a backup, mail encrypted to it can never be read again.</p>
          <button id="delete-vault" class="danger-button" type="button" hidden>Delete vault</button>
        </div>
      </details>
    </section>

    <section id="contacts-section" class="panel" aria-labelledby="contacts-heading">
      <div class="panel-heading">
        <h2 id="contacts-heading">Contacts</h2>
        <button id="add-contact" class="secondary-button" type="button">Add a contact</button>
      </div>
      <div id="contact-notices"></div>
      <div class="contacts-layout">
        <div>
          <ul id="contact-list" class="contact-list" aria-label="Saved contacts"></ul>
          <p id="contact-list-empty" class="form-note" hidden>No contacts yet. Add someone's public key to write to them.</p>
        </div>
        ${keyCard("recipient", "Their public key", "New contact")}
      </div>
    </section>

    <details id="message-tools" class="panel message-tools">
      <summary>Encrypt or decrypt without Gmail</summary>
      <p class="form-note">For other mail programs: write here and copy the encrypted text, or paste an encrypted message you received.</p>
      <h3>Write</h3>
      <div class="workspace-grid">
        <div class="message-column">
          <label for="plaintext">Message to send</label>
          <textarea id="plaintext" spellcheck="false" writingsuggestions="false" placeholder="Write your message"></textarea>
        </div>
        <div class="message-column">
          <div id="recipient-contact-picker" class="contact-picker"></div>
          <p id="message-target" class="form-note"></p>
          <label for="extra-recipients" class="spaced-label">Also send to (emails of verified contacts)</label>
          <input id="extra-recipients" type="text" spellcheck="false" autocomplete="off" placeholder="alice@example.com, bob@example.com">
          <button id="encrypt" type="button" disabled>Sign and encrypt</button>
        </div>
      </div>
      <div id="package-details" class="package-details">
        <div class="package-heading">
          <h3><label for="encrypted-package">Encrypted message</label></h3>
          <button id="copy-package" class="secondary-button" type="button" disabled>Copy encrypted message</button>
        </div>
        <textarea id="encrypted-package" spellcheck="false" placeholder="-----BEGIN PGP MESSAGE----- appears here, or paste one from GnuPG, Thunderbird, Proton, or Mailvelope"></textarea>
        <p class="form-note">Encrypted to: <span id="message-recipients">No message</span></p>
      </div>
      <h3>Read</h3>
      <div class="workspace-grid">
        <div class="message-column">
          <div id="sender-contact-picker" class="contact-picker"></div>
          ${keyCard("sender", "Sender's public key", "Sender")}
        </div>
        <div class="message-column">
          <label for="decrypted-message">Decrypted message</label>
          <output id="decrypted-message">Nothing decrypted yet</output>
          <button id="decrypt" type="button" disabled>Decrypt and verify</button>
        </div>
      </div>
    </details>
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
const identityUserId = getElement<HTMLSpanElement>("identity-user-id");
const identityFingerprint = getElement<HTMLElement>("identity-fingerprint");
const copyIdentityKeyButton = getElement<HTMLButtonElement>("copy-identity-key");
const advancedOptions = getElement<HTMLDetailsElement>("advanced-key-options");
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

const identitySection = getElement<HTMLElement>("identity-section");
const dataNotice = getElement<HTMLDivElement>("data-notice");
const setupNotes = getElement<HTMLDivElement>("setup-notes");
const contactsSection = getElement<HTMLElement>("contacts-section");
const addContactButton = getElement<HTMLButtonElement>("add-contact");
const messageTools = getElement<HTMLDetailsElement>("message-tools");
const setupGuide = getElement<HTMLElement>("setup-guide");
const showGuideButton = getElement<HTMLButtonElement>("show-guide");
const guideCopyKeyButton = getElement<HTMLButtonElement>("guide-copy-key");
const backupOptions = getElement<HTMLDetailsElement>("backup-options");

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
  confirm: confirmAction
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
      ? "Vault unlocked. Your own key is selected on both cards."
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
    advancedOptions.open = false;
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
    advancedOptions.open = false;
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
  const replaces = savedVault;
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
    const rotated = await rotateIdentityVault(vault, rotatePassphraseInput.value, { dropOldestRetiredKey });
    await storeAndActivate(rotated, replaces, attempt);
    advancedOptions.open = false;
    setStatus("Key rotated. Share your new public key; your old key still opens earlier mail.");
    focusVaultControl();
  });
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
      setStatus(`${message.current ? "" : "Earlier message. "}${message.description} Key ${formatFingerprint(message.signerFingerprint)}.${message.caution ? ` ${message.caution}` : ""}`);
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

for (const button of [copyIdentityKeyButton, guideCopyKeyButton]) {
  button.addEventListener("click", () => {
    if (session.identity) void copyText(session.identity.publicKey.armoredKey, "Your public key was copied. Share it, then compare fingerprints.");
  });
}

/** Opens a closed part of the page and puts the user at the field they need there. */
function goTo(section: HTMLDetailsElement, field: HTMLElement): void {
  section.open = true;
  field.focus();
  field.scrollIntoView({ block: "center" });
}

async function startNewContact(): Promise<void> {
  if (isBusy) return;
  await contactController.startNewContact();
  goTo(getElement<HTMLDetailsElement>("recipient-key-details"), getElement("recipient-public-key"));
}

getElement("go-to-restore").addEventListener("click", () => goTo(backupOptions, restoreFileInput));
getElement("guide-to-backup").addEventListener("click", () => goTo(backupOptions, backupPassphraseInput));
getElement("guide-to-contact").addEventListener("click", () => void startNewContact());
addContactButton.addEventListener("click", () => void startNewContact());
getElement("guide-to-verify").addEventListener("click", async () => {
  if (isBusy) return;
  await contactController.showFirstUnverified();
  getElement("recipient-trust-status").scrollIntoView({ block: "center" });
  getElement("verify-recipient-key").focus({ preventScroll: true });
});
getElement("hide-guide").addEventListener("click", () => {
  guideMemory.hidden = true;
  renderGuide();
  showGuideButton.focus();
});
showGuideButton.addEventListener("click", () => {
  guideMemory.hidden = false;
  renderGuide();
  getElement("hide-guide").focus();
});

async function createAndSaveVault(name: HTMLInputElement, email: HTMLInputElement, passphrase: HTMLInputElement): Promise<void> {
  const replaces = savedVault;
  if (replaces !== undefined && !await confirmVaultAction("replace")) return;
  await runOperation("Creating identity and encrypted vault...", async () => {
    const attempt = await getSessionBridge().beginUnlock();
    const created = await createIdentityVault({ name: name.value, email: email.value }, passphrase.value);
    await storeAndActivate(created, replaces, attempt);
    advancedOptions.open = false;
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
  { vault, identity }: { vault: IdentityVault; identity: UnlockedIdentity },
  replaces: unknown,
  attempt: UnlockAttempt,
  afterSaving?: () => Promise<void>
): Promise<void> {
  try {
    await storeVault(vault, replaces);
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
async function storeVault(vault: IdentityVault, replaces: unknown): Promise<void> {
  await orRefreshSavedVault(saveIdentityVault(vault, replaces));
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
    ? "Your saved private key will be replaced. Messages encrypted to it can no longer be read."
    : "Your encrypted identity will be deleted from this browser. Messages encrypted to it can no longer be read.", label);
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
  clearSecretInputs();
  // What is written in the message tools was cleared above, so whoever works there can carry on after unlocking.
  document.querySelectorAll<HTMLDetailsElement>("details").forEach((details) => {
    if (details !== messageTools) details.open = false;
  });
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
  vaultActionButton.classList.toggle("secondary-button", !view.needsPassphrase);
  identitySection.dataset.mode = view.mode;
  dataNotice.hidden = setupNotes.hidden = view.mode !== "setup";
  // Nothing to show there until there is an identity, unless contacts are saved or cannot be read.
  contactsSection.hidden = messageTools.hidden = storageReady && view.mode === "setup" && contactController.isEmpty;
  addContactButton.disabled = isBusy;
  guideCopyKeyButton.disabled = isBusy || !session.identity;
  renderGuide();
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
    identityUserId.textContent = `${user.name} <${user.email}>`;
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

function renderGuide(): void {
  const { fingerprint } = (savedVault ?? {}) as Partial<IdentityVault>;
  const { done, next } = getGuideProgress({
    hasIdentity: savedVault !== undefined,
    hasBackup: guideMemory.isBackedUp(fingerprint),
    ...contactController.counts
  });
  // A temporary identity is for trying things out, so it is not walked through the setup.
  const offered = storageReady && session.source !== "ephemeral";
  setupGuide.hidden = !offered || guideMemory.hidden;
  showGuideButton.hidden = !offered || !guideMemory.hidden;
  getElement("guide-heading").textContent = next ? "Get started" : "Setup complete";
  getElement("guide-steps").hidden = next === undefined;
  getElement("guide-finished").hidden = next !== undefined;
  for (const step of ["identity", "backup", "contact", "verify"] as const) {
    const item = getElement<HTMLLIElement>(`guide-${step}`);
    item.dataset.state = done.has(step) ? "done" : step === next ? "next" : "later";
    if (step === next) item.setAttribute("aria-current", "step");
    else item.removeAttribute("aria-current");
    item.querySelector(".guide-state")!.textContent = done.has(step) ? " (done)" : "";
    const actions = item.querySelector<HTMLElement>(".guide-actions");
    if (actions) actions.hidden = step !== next;
  }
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
    isBusy = false;
    renderControls();
    if (pending.identity) void syncSharedIdentity();
    if (pending.contacts) void refreshContacts();
  }
}

/** Clears every passphrase field and any pasted private key. */
function clearSecretInputs(): void {
  document.querySelectorAll<HTMLInputElement>('input[type="password"]').forEach((input) => {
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

followOtherWindows();
explainPassphraseProblems();
renderTrust();
void initializeVault();
void contactController.initialize().catch((error: unknown) => setStatus(formatError(error)));
