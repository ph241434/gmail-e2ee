import { changeVaultPassphrase, IdentityVaultPassphraseError, IdentityVaultUnlockError, releaseIdentity, unlockIdentityVault, type IdentityVault, type UnlockedIdentity } from "../pgp/identityVault";
import { formatFingerprint } from "../pgp/keys";
import {
  createRecoveryCopy, formatRecoveryCode, getRecoveryState, keysMissingFromCopy, openRecoveryCopy, parseRecoveryCode,
  readRecoveryFile, RecoveryCodeError, sealRecoveryCopy, validateRecoveryCopy, type RecoveryCopy, type RecoveryState
} from "../pgp/recovery";
import { createLockedVaultBackup } from "../pgp/identityBackup";
import { deleteRecoveryCopy, loadRecoveryCopy, saveRecoveryCopy } from "../storage/identityVaultStorage";
import type { VaultMode } from "./keySession";
import { clearPassphraseProblem, showPassphraseProblem } from "./passphraseProblem";
import { getSessionBridge, UnlockedMeanwhileError } from "./sessionBridge";

const codeAttributes = `class="recovery-code-input" type="text" maxlength="80" autocomplete="off"
  autocapitalize="characters" spellcheck="false" writingsuggestions="false"`;

const newPassphraseFields = (prefix: string, passphraseAttributes: string) => `
  <div class="passphrase-field">
    <label for="${prefix}-code">Recovery code</label>
    <input id="${prefix}-code" ${codeAttributes} required>
  </div>
  <div class="passphrase-field">
    <label for="${prefix}-passphrase">New vault passphrase</label>
    <input id="${prefix}-passphrase" ${passphraseAttributes}>
  </div>
  <div class="passphrase-field">
    <label for="${prefix}-passphrase-again">New vault passphrase again</label>
    <input id="${prefix}-passphrase-again" ${passphraseAttributes}>
  </div>`;

/** Shown while the vault is locked, and only if there is a recovery copy to open. */
export const recoverLockedVaultHtml = (passphraseAttributes: string) => `
  <details id="recover-options" class="advanced-options" hidden>
    <summary>Forgot your passphrase? Use your recovery code</summary>
    <form id="recover-form" class="vault-controls">
      ${newPassphraseFields("recover", passphraseAttributes)}
      <button id="recover" type="submit">Recover identity</button>
    </form>
  </details>`;

/** For a computer that has no recovery copy of its own. */
export const recoverFromFileHtml = (passphraseAttributes: string) => `
  <form id="recover-file-form" class="vault-controls" hidden>
    <div class="passphrase-field">
      <label for="recover-file">Recovery file</label>
      <input id="recover-file" type="file" accept=".json,application/json" required>
    </div>
    ${newPassphraseFields("recover-file", passphraseAttributes)}
    <button id="recover-from-file" class="secondary-button" type="submit">Recover from file</button>
  </form>`;

export const recoverySettingsHtml = (passphraseAttributes: string) => `
  <section id="recovery-settings" aria-label="Recovery code" hidden>
    <form id="recovery-form" class="vault-controls">
      <div class="passphrase-field">
        <label id="recovery-passphrase-label" for="recovery-passphrase"></label>
        <input id="recovery-passphrase" ${passphraseAttributes.replace("new-password", "current-password")}>
      </div>
      <button id="create-recovery-code" class="secondary-button" type="submit">Create recovery code</button>
      <button id="turn-off-recovery" class="danger-button" type="submit" value="off" hidden>Turn off recovery</button>
      <button id="download-recovery" class="secondary-button" type="button" hidden>Download recovery file</button>
      <p id="recovery-note" class="form-note"></p>
    </form>
    <form id="confirm-recovery-form" class="vault-controls" hidden>
      <p class="form-note">Write this code on paper now. It is shown only once and is not in use yet. Whoever has both this code and this browser's data, or your recovery file, can read all your messages. Do not photograph it or save it on a computer.</p>
      <output id="recovery-code" aria-label="Your new recovery code"></output>
      <div class="passphrase-field">
        <label for="confirm-recovery-code">Type the code from your paper</label>
        <input id="confirm-recovery-code" ${codeAttributes} required>
      </div>
      <button id="confirm-recovery" type="submit">Turn on recovery</button>
      <button id="cancel-recovery" class="secondary-button" type="button">Cancel</button>
    </form>
  </section>`;

/** Part of the form that rotates the key, which leaves the recovery copy without the new one. */
export const renewRecoveryHtml = `
  <div id="rotate-recovery-field" class="passphrase-field" hidden>
    <label for="rotate-recovery-code">Recovery code, to keep it working (optional)</label>
    <input id="rotate-recovery-code" ${codeAttributes}>
  </div>`;

interface RecoveryActions {
  run: (message: string, action: () => Promise<void>) => Promise<void>;
  status: (message: string) => void;
  confirm: (title: string, message: HTMLElement[], label: string) => Promise<boolean>;
  download: (filename: string, text: string) => void;
  savedVault: () => unknown;
  /** Runs work that needs the identity to stay unlocked until it ends. */
  whileUnlocked: <T>(work: (identity: UnlockedIdentity) => Promise<T>) => Promise<T>;
  storeVault: (vault: IdentityVault, replaces: unknown) => Promise<void>;
  focusVaultControl: () => void;
  renderControls: () => void;
}

export class RecoveryPanel {
  /** As last read from storage. Writes name it, so a window left open cannot replace a newer copy. */
  private saved: unknown;
  /** A new copy whose code is on screen but has not been typed back. Nothing of it is saved. */
  private proposed: { copy: RecoveryCopy; vault: unknown } | undefined;
  private busy = false;

  private readonly settings = element("recovery-settings");
  private readonly settingsForm = element<HTMLFormElement>("recovery-form");
  private readonly passphrase = element<HTMLInputElement>("recovery-passphrase");
  private readonly create = element<HTMLButtonElement>("create-recovery-code");
  private readonly turnOff = element<HTMLButtonElement>("turn-off-recovery");
  private readonly download = element<HTMLButtonElement>("download-recovery");
  private readonly confirmForm = element<HTMLFormElement>("confirm-recovery-form");
  private readonly shownCode = element("recovery-code");
  private readonly typedCode = element<HTMLInputElement>("confirm-recovery-code");
  private readonly options = element("recover-options");
  private readonly fileForm = element<HTMLFormElement>("recover-file-form");
  private readonly file = element<HTMLInputElement>("recover-file");
  private readonly renewField = element("rotate-recovery-field");
  private readonly renewCode = element<HTMLInputElement>("rotate-recovery-code");

  constructor(private readonly actions: RecoveryActions) {
    this.settingsForm.addEventListener("submit", (event) => {
      event.preventDefault();
      void (event.submitter === this.turnOff ? this.switchOff() : this.propose());
    });
    this.confirmForm.addEventListener("submit", (event) => {
      event.preventDefault();
      void this.switchOn();
    });
    element("cancel-recovery").addEventListener("click", () => {
      this.reset();
      actions.renderControls();
      actions.status("Nothing was changed. The code that was shown does not work.");
      this.passphrase.focus();
    });
    this.download.addEventListener("click", () => {
      const copy = this.usableCopy();
      if (!copy) return;
      actions.download(`gmail-e2ee-recovery-${copy.vault.fingerprint.slice(-8)}.json`, JSON.stringify(copy, null, 2));
      actions.status("Recovery file downloaded. It opens only with your recovery code, so keep the two apart. It does not hold your contacts.");
    });
    for (const [form, prefix] of [["recover-form", "recover"], ["recover-file-form", "recover-file"]]) {
      element(form).addEventListener("submit", (event) => {
        event.preventDefault();
        void this.recover(prefix);
      });
      element(`${prefix}-passphrase`).addEventListener("input", () =>
        clearPassphraseProblem(element<HTMLInputElement>(`${prefix}-passphrase-again`)));
    }
    for (const input of document.querySelectorAll<HTMLInputElement>(".recovery-code-input")) {
      input.addEventListener("input", () => clearPassphraseProblem(input));
    }
  }

  /** Reads what is saved now. Another window may have changed it. */
  async refresh(): Promise<void> {
    this.saved = await loadRecoveryCopy().catch(() => this.saved);
  }

  /** Forgets a code that is still on screen. */
  reset(): void {
    this.proposed = undefined;
    this.shownCode.textContent = "";
    this.typedCode.value = "";
    clearPassphraseProblem(this.typedCode);
    this.confirmForm.hidden = true;
    this.settingsForm.hidden = false;
  }

  render(mode: VaultMode, busy: boolean, storageReady: boolean): void {
    this.busy = busy || !storageReady;
    const state = this.state();
    const on = state !== "off";
    this.settings.hidden = mode !== "unlocked";
    this.confirmForm.hidden = !this.proposed;
    this.settingsForm.hidden = !!this.proposed;
    element("recovery-passphrase-label").textContent = on
      ? "Vault passphrase, to replace the recovery code or turn it off"
      : "Vault passphrase, to set up a recovery code";
    this.create.textContent = on ? "Replace recovery code" : "Create recovery code";
    this.turnOff.hidden = !on;
    this.download.hidden = !on;
    element("recovery-note").textContent = state === "outdated"
      ? "Recovery is out of date. The code would bring back other keys than the ones you use now. Replace the code to fix this."
      : on
        ? "A new code replaces the old one here. A recovery file you downloaded earlier still opens with the code it was made for."
        : "Optional. A code on paper lets you set a new passphrase if you forget yours. It cannot be set up once you are locked out.";
    const status = element("recovery-status");
    status.hidden = !on;
    status.textContent = state === "outdated"
      ? "Recovery code: out of date"
      : on ? `Recovery code: on since ${new Date((this.saved as RecoveryCopy).createdAt).toLocaleDateString()}` : "";
    this.options.hidden = mode !== "locked" || !on;
    // Like restoring a backup, but it sets a passphrase, so it starts from a locked or empty browser.
    this.fileForm.hidden = mode !== "locked" && mode !== "setup";
    this.renewField.hidden = !on;
    for (const form of [this.settings, this.options, this.fileForm]) {
      for (const control of form.querySelectorAll<HTMLInputElement | HTMLButtonElement>("input, button")) {
        // A disabled field is not checked by the browser, so a hidden one cannot stop a form.
        control.disabled = this.busy || !!control.closest("[hidden]");
      }
    }
    this.renewCode.disabled = this.busy || !on;
  }

  isOn(): boolean {
    return this.state() !== "off";
  }

  isOutdated(): boolean {
    return this.state() === "outdated";
  }

  /** Extra words for the question before another identity replaces the saved one. */
  replacementNote(): string {
    return !this.isOn() ? "" : " Unless the new one is the same identity, your recovery code stops working too.";
  }

  /**
   * Reads the code typed for a rotation. Undefined if none was, and `false` if it cannot be one,
   * which is then explained next to the field.
   */
  readRenewalCode(): string | undefined | false {
    if (!this.isOn() || !this.renewCode.value.trim()) return undefined;
    return readCode(this.renewCode) ?? false;
  }

  /** The renewed copy for a rotated identity. A code that does not open the present copy is refused, not adopted. */
  async renew(code: string): Promise<(rotated: UnlockedIdentity) => Promise<{ copy: RecoveryCopy; replaces: unknown }>> {
    const replaces = this.saved;
    releaseIdentity(await openRecoveryCopy(validateRecoveryCopy(replaces), code));
    return async (rotated) => {
      try {
        return { copy: await sealRecoveryCopy(rotated, code), replaces };
      } catch (error) {
        releaseIdentity(rotated);
        throw error;
      }
    };
  }

  explainRenewalProblem(): void {
    showPassphraseProblem(this.renewCode, "This is not your recovery code. The key was not rotated.");
  }

  /** "off" also stands for a copy that is damaged or belongs to somebody else, because it recovers nothing here. */
  private state(): Exclude<RecoveryState, "foreign"> {
    const state = getRecoveryState(this.saved, this.actions.savedVault());
    return state === "foreign" || !this.usableCopy() ? "off" : state;
  }

  private usableCopy(): RecoveryCopy | undefined {
    try {
      return validateRecoveryCopy(this.saved);
    } catch {
      return undefined;
    }
  }

  private async propose(): Promise<void> {
    if (this.busy) return;
    const passphrase = this.passphrase.value;
    let wrongPassphrase = false;
    await this.actions.run("Creating recovery code...", async () => {
      const vault = this.actions.savedVault();
      try {
        const { code, copy } = await this.actions.whileUnlocked(() => createRecoveryCopy(vault, passphrase));
        this.proposed = { copy, vault };
        this.shownCode.textContent = formatRecoveryCode(code);
      } catch (error) {
        wrongPassphrase = error instanceof IdentityVaultUnlockError;
        throw wrongPassphrase ? new Error("The passphrase was not right. No recovery code was created.") : error;
      }
      this.actions.status("Write the recovery code down, then type it from your paper to turn recovery on.");
    });
    if (wrongPassphrase) showPassphraseProblem(this.passphrase, "This is not your vault passphrase. Nothing was changed.");
    else if (this.proposed) this.typedCode.focus();
  }

  private async switchOn(): Promise<void> {
    const { proposed } = this;
    if (this.busy || !proposed) return;
    const code = readCode(this.typedCode);
    if (!code) return;
    let wrongCode = false;
    await this.actions.run("Checking recovery code...", async () => {
      try {
        await this.actions.whileUnlocked(async () => releaseIdentity(await openRecoveryCopy(proposed.copy, code)));
      } catch (error) {
        wrongCode = error instanceof RecoveryCodeError;
        throw error;
      }
      try {
        await saveRecoveryCopy(proposed.copy, proposed.vault, this.saved);
      } catch (error) {
        this.reset();
        throw new Error(`${messageOf(error)} The new recovery code does not work.`);
      }
      this.saved = proposed.copy;
      this.reset();
      this.actions.status("Recovery is on. Keep the paper somewhere safe, away from this computer.");
    });
    if (wrongCode) showPassphraseProblem(this.typedCode, "This is not the code shown above.");
    else if (!this.proposed && !this.settings.hidden) this.create.focus();
  }

  private async switchOff(): Promise<void> {
    if (this.busy) return;
    const passphrase = this.passphrase.value;
    let wrongPassphrase = false;
    await this.actions.run("Turning off recovery...", async () => {
      const vault = this.actions.savedVault();
      try {
        await this.actions.whileUnlocked(async () => releaseIdentity(await unlockIdentityVault(vault, passphrase)));
      } catch (error) {
        wrongPassphrase = error instanceof IdentityVaultUnlockError;
        throw wrongPassphrase ? new Error("The passphrase was not right. Recovery is still on.") : error;
      }
      await deleteRecoveryCopy(vault, this.saved);
      this.saved = undefined;
      this.actions.status("Recovery is off, and the code no longer works here. A recovery file you downloaded still opens with it.");
    });
    if (wrongPassphrase) showPassphraseProblem(this.passphrase, "This is not your vault passphrase. Nothing was changed.");
  }

  private async recover(prefix: string): Promise<void> {
    if (this.busy) return;
    const [codeInput, passphraseInput, againInput] =
      ["code", "passphrase", "passphrase-again"].map((name) => element<HTMLInputElement>(`${prefix}-${name}`));
    const passphrase = passphraseInput.value;
    const code = readCode(codeInput);
    if (!code) return;
    if (passphrase !== againInput.value) {
      showPassphraseProblem(againInput, "The two new passphrases are not the same.");
      return;
    }
    const file = prefix === "recover-file" ? this.file.files?.[0] : undefined;
    let wrongCode = false;
    await this.actions.run("Opening recovery copy...", async () => {
      const replaces = this.actions.savedVault();
      const copy = file ? readRecoveryFile(await file.text()) : validateRecoveryCopy(this.saved);
      let vault: IdentityVault;
      try {
        const identity = await openRecoveryCopy(copy, code);
        const question = this.describe(copy, identity, replaces);
        releaseIdentity(identity);
        if (!await this.actions.confirm("Recover this identity?", question, "Recover")) {
          this.actions.status("Nothing was recovered or changed.");
          return;
        }
        this.actions.status("Sealing your keys under the new passphrase...");
        vault = await changeVaultPassphrase(copy.vault, code, passphrase);
      } catch (error) {
        wrongCode = error instanceof RecoveryCodeError;
        if (error instanceof IdentityVaultPassphraseError && passphrase === code) {
          throw new Error("Choose a passphrase that is different from the recovery code.");
        }
        throw error;
      }
      let saved = false;
      let locked = true;
      try {
        await getSessionBridge().commitWhileLocked(async () => {
          await this.actions.storeVault(vault, replaces);
          saved = true;
        });
      } catch (error) {
        if (!saved) {
          throw error instanceof UnlockedMeanwhileError ? new Error(`${error.message} Nothing was recovered or changed.`) : error;
        }
        locked = false;
      }
      this.file.value = "";
      this.actions.status(`Identity recovered. Unlock with your new passphrase, then create a new recovery code, because this one has been typed into a computer. Earlier backups still need the passphrase they were made with.${
        locked ? "" : " Other windows could not be locked, so close them."}`);
      this.actions.focusVaultControl();
    });
    if (wrongCode) showPassphraseProblem(codeInput, "This recovery code does not open the recovery copy. Nothing was changed.");
  }

  /** What the owner agrees to: whose identity it is, and what would be lost. */
  private describe(copy: RecoveryCopy, { publicKey }: UnlockedIdentity, vault: unknown): HTMLElement[] {
    const { name, email } = publicKey.primaryUser;
    const parts: HTMLElement[] = [
      paragraph(`${name} <${email}>\nFingerprint ${formatFingerprint(publicKey.fingerprint)}`),
      paragraph("Its keys will be saved in this browser under your new passphrase. The old passphrase stops working here.")
    ];
    const state = getRecoveryState(copy, vault);
    if (state === "off" || state === "current") return parts;
    const missing = keysMissingFromCopy(copy, vault);
    parts.push(paragraph(state === "foreign"
      ? "A different identity is saved in this browser now. It will be replaced, and messages encrypted to it can no longer be read here."
      : missing.length
        ? `The vault saved here has ${missing.length === 1 ? "a key" : `${missing.length} keys`} that the recovery copy lacks: ${missing.map(formatFingerprint).join(", ")}. Messages encrypted to ${missing.length === 1 ? "it" : "them"} can no longer be read.`
        : "The vault saved here is not the same as the recovery copy, and will be replaced by it."));
    const backup = lockedBackup(vault);
    if (backup) {
      const keep = document.createElement("button");
      keep.type = "button";
      keep.id = "keep-locked-vault";
      keep.className = "secondary-button";
      keep.textContent = "Download the locked vault first";
      keep.addEventListener("click", () => this.actions.download(backup.filename, backup.text));
      parts.push(paragraph("Keep a copy of the locked vault in case you remember its passphrase. It can be restored like a backup."), keep);
    }
    return parts;
  }
}

function lockedBackup(vault: unknown): { filename: string; text: string } | undefined {
  try {
    return { filename: `gmail-e2ee-locked-vault-${(vault as IdentityVault).fingerprint.slice(-8)}.json`, text: createLockedVaultBackup(vault) };
  } catch {
    // Too damaged to be of any use later.
    return undefined;
  }
}

/** The typed code, or undefined after saying next to the field what is wrong with it. */
function readCode(input: HTMLInputElement): string | undefined {
  try {
    return parseRecoveryCode(input.value);
  } catch (error) {
    showPassphraseProblem(input, messageOf(error));
    return undefined;
  }
}

function messageOf(error: unknown): string {
  return error instanceof Error ? error.message : "Unexpected error.";
}

function paragraph(text: string): HTMLParagraphElement {
  const created = document.createElement("p");
  created.textContent = text;
  return created;
}

function element<T extends HTMLElement = HTMLElement>(id: string): T {
  const found = document.getElementById(id);
  if (!found) throw new Error(`Element "${id}" was not found.`);
  return found as T;
}
