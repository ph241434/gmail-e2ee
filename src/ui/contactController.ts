import type * as openpgp from "openpgp";
import { inspectContactKey, isVerifiedContactKey, normalizeContactKey, type Contact } from "../contacts/contact";
import type { ContactLookup, ContactSnapshots, ReadyRecipient } from "../contacts/recipients";
import { findReplacedKeyOwners, type MessageHistory } from "../contacts/readMessage";
import { contactSigners, listTrustedSigners, trustedOwnSigners, type TrustedSigner } from "../contacts/signers";
import type { UnlockedIdentity } from "../pgp/identityVault";
import { formatFingerprint, inspectPublicKey, type KeyValidity } from "../pgp/keys";
import { ContactStore, type DamagedContact } from "../storage/contactStorage";
import { isPublicKeyVerified, markPublicKeyUnverified, markPublicKeyVerified } from "../trust/publicKeyTrust";
import type { KeySession } from "./keySession";
import { getSessionBridge } from "./sessionBridge";

/** Which binding a card controls: the key we encrypt to, or the signer we require. */
export type BindingSlot = "recipient" | "sender";

/** The choice of the user's own key in the lists. Contact IDs are UUIDs, so none can be this. */
const OWN_KEY = "own";

const SLOTS = ["recipient", "sender"] as const;
const PICKER_LABELS: Record<BindingSlot, string> = { recipient: "Encrypt to", sender: "Expected signer" };

interface ContactView {
  slot: BindingSlot;
  contact?: Contact;
  /** Whether the saved contact's key can still be used. */
  validity?: KeyValidity;
  select: HTMLSelectElement;
  name: HTMLInputElement;
  email: HTMLInputElement;
  save: HTMLButtonElement;
  remove: HTMLButtonElement;
  warning: HTMLParagraphElement;
  history: HTMLDivElement;
  keyText: HTMLTextAreaElement;
}

interface ContactUiActions {
  run: (message: string, action: () => Promise<void>) => Promise<void>;
  changed: () => void;
  status: (message: string) => void;
  confirm: (title: string, message: string) => Promise<boolean>;
  /** Shows the contact card. */
  open: () => void;
  /** Leaves the contact card, because its contact is gone. */
  close: () => void;
}

export class ContactController {
  // A failed announcement must not turn a saved decision into a reported error; the next
  // render of any other page reads the saved contacts anyway.
  private readonly store = new ContactStore(undefined, () => {
    void getSessionBridge().announceContactsChanged().catch(() => undefined);
  });
  private readonly views: Record<BindingSlot, ContactView>;
  private contacts: Contact[] = [];
  /** Whether each listed contact's key can still be used, by contact ID. */
  private validity = new Map<string, KeyValidity>();
  private ready = false;
  private busy = false;

  constructor(private readonly session: KeySession, private readonly actions: ContactUiActions) {
    this.views = { recipient: this.mount("recipient"), sender: this.mount("sender") };
  }

  async initialize(): Promise<void> {
    await this.reloadList();
    this.render();
  }

  resetBindings(): void {
    for (const view of Object.values(this.views)) {
      view.contact = undefined;
      view.select.value = "";
      view.name.value = "";
      view.email.value = "";
    }
    this.render();
  }

  setBusy(busy: boolean): void {
    this.busy = busy;
    this.render();
  }

  isOwnKey(slot: BindingSlot): boolean {
    return this.session.isOwnKey(this.fingerprint(slot));
  }

  /** True once the saved contacts were read and there are none. */
  get isEmpty(): boolean {
    return this.ready && !this.contacts.length && !document.getElementById("damaged-contacts");
  }

  get counts(): { contacts: number; verifiedContacts: number } {
    return {
      contacts: this.contacts.length,
      verifiedContacts: this.contacts.filter((contact) => this.describe(contact) === "Verified").length
    };
  }

  /** Empties the contact card, ready for someone else's public key. */
  startNewContact(): Promise<void> {
    return this.choose("recipient", "");
  }

  /** Puts a contact that still has to be verified on the contact card. */
  async showFirstUnverified(): Promise<void> {
    const waiting = this.contacts.filter((contact) => ["Not verified", "Key changed"].includes(this.describe(contact)));
    const next = waiting.find(({ id }) => id === this.views.recipient.contact?.id) ?? waiting[0];
    if (next && next.id !== this.views.recipient.contact?.id) await this.choose("recipient", next.id);
    if (next) this.actions.open();
  }

  /** Saved contacts, for resolving extra recipients by email and for the record of verified messages. */
  get lookup(): ContactLookup & ContactSnapshots & MessageHistory {
    return this.store;
  }

  /** Reads and writes the contacts of a backup. */
  get backups(): Pick<ContactStore, "exportBackup" | "prepareRestore" | "restore"> {
    return this.store;
  }

  /** The key on the "Encrypt to" card, tied to the saved contact as it is now. Call after checkBeforeUse. */
  selectedRecipient(): ReadyRecipient | undefined {
    const { recipientPublicKey: key, recipientFingerprint: fingerprint } = this.session;
    if (!key || !fingerprint) return undefined;
    const { contact } = this.views.recipient;
    const own = this.isOwnKey("recipient");
    return {
      key, fingerprint, own, name: contact?.name ?? "", email: contact?.email ?? "",
      ...(contact && !own ? { contact: { id: contact.id, revision: contact.revision } } : {})
    };
  }

  /** Follows contacts changed in another window. A card whose contact is gone or revoked is cleared or marked. */
  async refresh(): Promise<void> {
    await this.reloadList();
    for (const slot of SLOTS) {
      const { contact } = this.views[slot];
      const fingerprint = this.fingerprint(slot);
      if (!contact) {
        if (fingerprint && !this.isOwnKey(slot) && await this.store.isRevoked(fingerprint)) this.setKey(slot);
        continue;
      }
      const current = this.contacts.find((candidate) => candidate.id === contact.id);
      if (this.views[slot].contact !== contact) continue;
      // An unchanged contact is left alone, so nothing being typed on its card is lost.
      if (!current) {
        this.clearView(slot);
        if (slot === "recipient") this.actions.close();
      }
      else if (JSON.stringify(current) !== JSON.stringify(contact)) await this.applyToBindings(current);
    }
    this.actions.changed();
  }

  /**
   * Whose signature the "Expected signer" card asks for: the user, a saved contact, or an
   * unsaved key verified for this session. Includes their replaced keys, marked as such.
   * Loading a replaced key as an unsaved one does not make it a current key again.
   */
  async expectedSigners(identity: UnlockedIdentity): Promise<TrustedSigner[]> {
    const { contact } = this.views.sender;
    if (this.isOwnKey("sender")) return trustedOwnSigners(this.store, identity);
    if (contact) return contactSigners(await this.store.get(contact.id));
    const { senderPublicKey: key, senderFingerprint: fingerprint } = this.session;
    if (!key || !fingerprint) return [];
    const known = (await listTrustedSigners(this.store, identity)).filter((signer) => signer.fingerprint === fingerprint);
    if (known.length || (await findReplacedKeyOwners(this.store, (replaced) => replaced === fingerprint)).length) return known;
    return [{ key, fingerprint, name: "", email: "", kind: "session" }];
  }

  statusLabel(slot: BindingSlot, verified: boolean): string {
    const view = this.views[slot];
    if (this.isOwnKey(slot)) return "Your key";
    const key = view.contact?.key;
    if (this.isUnusableKey(slot)) return view.validity === "revoked" ? "Key revoked" : "Key expired";
    if (key?.status === "changed" && key.fingerprint === this.fingerprint(slot)) return "Key changed";
    return verified ? view.contact ? "Verified contact" : "Verified this session" : "Unverified";
  }

  /** True when the card shows a saved key that expired or was revoked, so it cannot be verified. */
  isUnusableKey(slot: BindingSlot): boolean {
    const view = this.views[slot];
    return !!view.contact && view.validity !== undefined && view.validity !== "valid" &&
      view.contact.key.fingerprint === this.fingerprint(slot);
  }

  async importKey(slot: BindingSlot, armoredKey: string): Promise<void> {
    const view = this.views[slot];
    if (view.contact) {
      const before = view.contact.key;
      const updated = await this.store.updateKey(view.contact.id, view.contact.revision, armoredKey);
      await this.applyToBindings(updated, slot);
      await this.reloadList();
      const withdrawn = updated.key.status === "revoked" || (updated.key.fingerprint === before.fingerprint &&
        JSON.stringify(updated.key.changes) !== JSON.stringify(before.changes));
      this.actions.status(withdrawn
        ? "Revocation saved. The revoked key is no longer used to encrypt or to confirm who signed a message."
        : updated.key.status === "changed"
        ? "Contact key changed. Compare the new fingerprint before using it."
        : "Contact key loaded. Its saved verification applies only to this fingerprint.");
    } else {
      await this.store.learnRevocation(armoredKey);
      // The key may be an older copy, from before its owner revoked it or cancelled part of it.
      const parsed = await this.store.checkUnsavedKey(await normalizeContactKey(armoredKey));
      this.setKey(slot, parsed.key, parsed.fingerprint);
      view.keyText.value = parsed.armoredKey;
      if (!this.session.isOwnKey(parsed.fingerprint)) {
        // Prefill from the key's self-signed primary user ID; the user can still edit before saving.
        const { name, email } = parsed.primaryUser;
        view.name.value ||= name;
        view.email.value ||= parsed.emails.includes(email) ? email : parsed.emails[0] ?? "";
      }
      this.actions.status(this.session.isOwnKey(parsed.fingerprint)
        ? "This is your own key."
        : `Public key for ${parsed.emails.join(", ") || "no email"} imported. Compare its fingerprint before use.`);
    }
    this.actions.changed();
  }

  async setVerified(slot: BindingSlot, verified: boolean): Promise<void> {
    const view = this.views[slot];
    const trust = slot === "recipient" ? this.session.recipientTrust : this.session.senderTrust;
    const fingerprint = this.fingerprint(slot);
    if (!trust || !fingerprint || this.isOwnKey(slot)) return;
    // A failed persistence operation must not leave a verified in-memory decision.
    this.setTrust(slot, markPublicKeyUnverified(trust));
    this.actions.changed();
    if (view.contact) {
      const updated = await this.store.setVerified(view.contact.id, view.contact.revision, fingerprint, verified);
      await this.applyToBindings(updated);
      await this.reloadList();
      this.actions.status(verified ? "Contact fingerprint verified and saved." : "Contact verification cleared.");
    } else {
      this.setTrust(slot, verified ? markPublicKeyVerified(trust) : markPublicKeyUnverified(trust));
      this.actions.status(verified ? "Fingerprint verified for this session." : "Fingerprint verification cleared.");
    }
    this.actions.changed();
  }

  async checkBeforeUse(slot: BindingSlot): Promise<void> {
    const view = this.views[slot];
    if (this.isOwnKey(slot)) return;
    const fingerprint = this.fingerprint(slot);
    if (!view.contact) {
      const key = slot === "recipient" ? this.session.recipientPublicKey : this.session.senderPublicKey;
      if (!fingerprint || !key) return;
      try {
        const loaded = await inspectPublicKey(key);
        const current = await this.store.checkUnsavedKey(loaded);
        if (current.armoredKey === loaded.armoredKey) return;
        throw new Error("The owner has cancelled part of this key. Import it again before use.");
      } catch (error) {
        this.setKey(slot);
        this.actions.changed();
        throw error;
      }
    }
    let current: Contact;
    try {
      current = await this.store.get(view.contact.id);
    } catch (error) {
      this.setKey(slot);
      this.actions.changed();
      throw error;
    }
    const stale = !isVerifiedContactKey(current, this.fingerprint(slot)) || current.email !== view.contact.email;
    await this.applyToBindings(current);
    this.actions.changed();
    if (stale) throw new Error("Contact key or verification changed. Review its current fingerprint before use.");
  }

  private mount(slot: BindingSlot): ContactView {
    document.getElementById(`${slot}-contact-picker`)!.innerHTML = `
      <label for="${slot}-contact">${PICKER_LABELS[slot]}</label>
      <select id="${slot}-contact" disabled><option value="">Unsaved key</option></select>`;
    document.getElementById(`${slot}-contact-editor`)!.innerHTML = `
      <form id="${slot}-contact-form" class="contact-form">
        <div><label for="${slot}-contact-name">Contact name</label>
          <input id="${slot}-contact-name" type="text" maxlength="80" required></div>
        <div><label for="${slot}-contact-email">Contact email</label>
          <input id="${slot}-contact-email" type="email" maxlength="254" required></div>
        <div class="button-row">
          <button id="${slot}-save-contact" class="secondary-button" type="submit" disabled>Save as contact</button>
          <button id="${slot}-delete-contact" class="danger-button" type="button" hidden>Delete contact</button>
        </div>
      </form>
      <details class="contact-history"><summary>Verification history</summary>
        <div id="${slot}-contact-history"></div></details>`;
    const view: ContactView = {
      slot,
      select: document.getElementById(`${slot}-contact`) as HTMLSelectElement,
      name: document.getElementById(`${slot}-contact-name`) as HTMLInputElement,
      email: document.getElementById(`${slot}-contact-email`) as HTMLInputElement,
      save: document.getElementById(`${slot}-save-contact`) as HTMLButtonElement,
      remove: document.getElementById(`${slot}-delete-contact`) as HTMLButtonElement,
      warning: document.getElementById(`${slot}-key-warning`) as HTMLParagraphElement,
      history: document.getElementById(`${slot}-contact-history`) as HTMLDivElement,
      keyText: document.getElementById(`${slot}-public-key`) as HTMLTextAreaElement
    };
    view.select.addEventListener("change", () => {
      void this.choose(slot, view.select.value).then(() => view.select.focus());
    });
    document.getElementById(`${slot}-contact-form`)!.addEventListener("submit", (event) => {
      event.preventDefault();
      void this.actions.run("Saving contact...", async () => {
        if (view.contact) {
          const updated = await this.store.updateDetails(view.contact.id, view.contact.revision, view.name.value, view.email.value);
          await this.applyToBindings(updated);
        } else {
          if (!this.fingerprint(slot)) throw new Error("Import a public key before saving this contact.");
          if (this.isOwnKey(slot)) throw new Error("This is your own key. It is already saved in your identity vault.");
          await this.apply(slot, await this.store.create(view.name.value, view.email.value, view.keyText.value));
        }
        await this.reloadList();
        this.actions.changed();
        this.actions.status("Contact saved. A new contact or changed email requires fingerprint verification.");
      }).then(() => {
        if (view.save.checkVisibility()) view.save.focus();
        else document.getElementById(`verify-${slot}-key`)!.focus();
      });
    });
    view.remove.addEventListener("click", async () => {
      const contact = view.contact;
      if (!contact || !await this.actions.confirm("Delete contact?", `Delete ${contact.name} and its saved key, trust, and key-change history?`)) return;
      await this.actions.run("Deleting contact...", async () => {
        await this.store.delete(contact.id, contact.revision);
        for (const other of SLOTS) {
          if (this.views[other].contact?.id === contact.id) this.clearView(other);
        }
        await this.reloadList();
        this.actions.changed();
        this.actions.status("Contact deleted. Active trust for that contact was cleared.");
      });
      if (slot === "recipient") this.actions.close();
      else view.select.focus();
    });
    return view;
  }

  /** Puts the user's own key into a card, to write to themselves or read their own messages. */
  private chooseOwn(slot: BindingSlot): Promise<void> {
    return this.actions.run("Loading your key...", async () => {
      const own = this.session.identity?.publicKey.armoredKey;
      if (!own) return;
      this.clearView(slot);
      await this.importKey(slot, own);
    });
  }

  /** Loads a saved contact into a card, or empties the card for a key that is not saved. */
  private choose(slot: BindingSlot, id: string): Promise<void> {
    if (id === OWN_KEY) return this.chooseOwn(slot);
    this.setKey(slot);
    this.views[slot].contact = undefined;
    this.actions.changed();
    return this.actions.run("Loading contact...", async () => {
      if (id) await this.apply(slot, await this.store.get(id));
      else this.clearView(slot);
      this.actions.changed();
      // The view for a new contact explains itself.
      this.actions.status(id ? "Contact loaded." : slot === "recipient" ? "" : "Using an unsaved public key.");
    });
  }

  private describe(contact: Contact): string {
    const validity = this.validity.get(contact.id);
    if (contact.key.status === "revoked" || validity === "revoked") return "Key revoked";
    if (validity !== "valid") return "Key expired";
    return { verified: "Verified", changed: "Key changed", unverified: "Not verified" }[contact.key.status];
  }

  /** The list of contacts. Built with text nodes only: names come from other people's keys. */
  private renderList(): void {
    const names = this.contacts.map(({ name }) => name);
    document.getElementById("contact-list")!.replaceChildren(...this.contacts.map((contact) => {
      const status = this.describe(contact);
      const button = document.createElement("button");
      button.type = "button";
      button.dataset.contact = contact.id;
      for (const [className, text] of [["contact-name", contact.name], ["contact-email", contact.email], ["row-state", status]]) {
        const part = document.createElement("bdi");
        part.className = className;
        part.textContent = text;
        // The address is on the contact's own view. Here it only tells two people of one name apart.
        part.hidden = className === "contact-email" && names.filter((name) => name === contact.name).length < 2;
        button.append(part);
      }
      button.classList.toggle("is-verified", status === "Verified");
      button.addEventListener("click", () => void this.choose("recipient", contact.id).then(() => {
        if (this.views.recipient.contact?.id === contact.id) this.actions.open();
      }));
      const item = document.createElement("li");
      item.append(button);
      return item;
    }));
    document.getElementById("contact-list-empty")!.hidden = !this.ready || this.contacts.length > 0;
  }

  /** The user's own key can be chosen for as long as an identity is active. */
  private renderOwnChoice(slot: BindingSlot): void {
    const { select } = this.views[slot];
    const listed = select.querySelector<HTMLOptionElement>(`option[value="${OWN_KEY}"]`);
    if (!this.session.identity) listed?.remove();
    else if (!listed) select.add(new Option("Yourself", OWN_KEY));
    if (this.isOwnKey(slot)) select.value = OWN_KEY;
    else if (select.value === OWN_KEY) select.value = this.views[slot].contact?.id ?? "";
  }

  private async apply(slot: BindingSlot, contact: Contact): Promise<void> {
    const view = this.views[slot];
    // Whatever its validity, so a contact with an expired or revoked key can be opened,
    // given a new key, or deleted.
    const parsed = await inspectContactKey(contact.key.publicKeyArmored);
    view.contact = contact;
    // A withdrawal recorded elsewhere counts even if this copy of the key does not carry it.
    view.validity = contact.key.status === "revoked" ? "revoked" : parsed.validity;
    view.select.value = contact.id;
    view.name.value = contact.name;
    view.email.value = contact.email;
    view.keyText.value = contact.key.publicKeyArmored;
    this.setKey(slot, parsed.key, parsed.fingerprint);
    // An expired key can still open earlier messages that are on record, but nothing is encrypted to it.
    const usable = view.validity === "valid" || (slot === "sender" && view.validity !== "revoked");
    if (usable && contact.key.status === "verified" && contact.key.fingerprint === parsed.fingerprint) {
      const trust = slot === "recipient" ? this.session.recipientTrust : this.session.senderTrust;
      this.setTrust(slot, markPublicKeyVerified(trust!));
    }
    this.render();
  }

  private async applyToBindings(contact: Contact, forceSlot?: BindingSlot): Promise<void> {
    for (const slot of SLOTS) {
      const view = this.views[slot];
      if (view.contact?.id !== contact.id) continue;
      // Re-apply only where the card still shows the saved key, so an unsaved draft is never
      // replaced by restored trust.
      if (slot === forceSlot || (this.fingerprint(slot) && this.fingerprint(slot) === view.contact.key.fingerprint)) {
        await this.apply(slot, contact);
      } else {
        view.contact = contact;
        view.name.value = contact.name;
        view.email.value = contact.email;
      }
    }
    this.render();
  }

  private clearView(slot: BindingSlot): void {
    const view = this.views[slot];
    view.contact = undefined;
    view.select.value = "";
    view.name.value = "";
    view.email.value = "";
    view.keyText.value = "";
    this.setKey(slot);
    this.render();
  }

  private async reloadList(): Promise<void> {
    let readable: Awaited<ReturnType<ContactStore["listReadable"]>>;
    try {
      readable = await this.store.listReadable();
    } catch (error) {
      this.showStorageProblem(error instanceof Error ? error.message : "Unable to read saved contacts.");
      throw error;
    }
    const { contacts, damaged } = readable;
    const validity = await Promise.all(contacts.map(async ({ id, key }): Promise<[string, KeyValidity]> =>
      [id, (await inspectContactKey(key.publicKeyArmored)).validity]));
    this.showStorageProblem();
    this.ready = true;
    this.contacts = contacts;
    this.validity = new Map(validity);
    this.showDamaged(damaged);
    for (const view of Object.values(this.views)) {
      view.select.replaceChildren(new Option("Unsaved key", ""));
      for (const contact of this.contacts) view.select.add(new Option(`${contact.name} (${contact.email})`, contact.id));
      view.select.value = view.contact?.id ?? "";
    }
    this.renderList();
  }

  /** Stays on screen, unlike the status line: an empty list alone would look as if the contacts were gone. */
  private showStorageProblem(message?: string): void {
    const id = "contact-storage-problem";
    document.getElementById(id)?.remove();
    if (!message) return;
    const notice = document.createElement("p");
    notice.id = id;
    notice.className = "key-warning";
    notice.setAttribute("role", "alert");
    notice.textContent = message;
    document.getElementById("contact-notices")!.append(notice);
  }

  /** Names saved contacts that failed their checks, with a way to delete them. */
  private showDamaged(damaged: DamagedContact[]): void {
    const id = "damaged-contacts";
    document.getElementById(id)?.remove();
    if (!damaged.length) return;
    const notice = document.createElement("div");
    notice.id = id;
    notice.className = "key-warning";
    notice.setAttribute("role", "alert");
    for (const record of damaged) {
      const line = document.createElement("p");
      line.textContent = `The saved contact for ${record.label} is damaged and is not used. Delete it, then add this person again. `;
      const remove = document.createElement("button");
      remove.type = "button";
      remove.className = "danger-button";
      remove.textContent = "Delete damaged contact";
      remove.addEventListener("click", async () => {
        if (!await this.actions.confirm("Delete damaged contact?", `Delete the damaged contact for ${record.label}? You will need their public key to add them again.`)) return;
        await this.actions.run("Deleting damaged contact...", async () => {
          await this.store.deleteDamaged(record.id);
          await this.reloadList();
          this.actions.status("Damaged contact deleted.");
        });
      });
      line.append(remove);
      notice.append(line);
    }
    document.getElementById("contact-notices")!.append(notice);
  }

  private render(): void {
    for (const button of document.querySelectorAll<HTMLButtonElement>("#contact-list button")) {
      button.disabled = this.busy || !this.ready;
    }
    for (const slot of SLOTS) {
      const view = this.views[slot];
      const key = view.contact?.key;
      const own = this.isOwnKey(slot);
      const changed = key?.status === "changed" && key.fingerprint === this.fingerprint(slot);
      const loaded = !!this.fingerprint(slot);
      const verified = this.isVerified(slot);
      this.renderOwnChoice(slot);
      view.select.disabled = this.busy || !this.ready;
      view.name.disabled = this.busy || !this.ready;
      view.email.disabled = this.busy || !this.ready;
      view.save.disabled = this.busy || !this.ready || own || (!view.contact && !this.fingerprint(slot));
      view.save.classList.toggle("secondary-button", !!view.contact);
      view.save.textContent = view.contact ? "Save contact details" : "Save as contact";
      view.remove.hidden = !view.contact;
      view.remove.disabled = this.busy;
      const unusable = this.isUnusableKey(slot);
      view.warning.hidden = !changed && !unusable;
      view.warning.textContent = unusable
        ? view.validity === "revoked"
          ? "The owner revoked this key, or withdrew this address from it. Ask for their new public key and load it below."
          : "This key has expired. Ask for an updated public key and load it below."
        : changed ? "Key changed. Compare this fingerprint again before use." : "";
      const text = (part: string, value: string) => { document.getElementById(`${slot}-${part}`)!.textContent = value; };
      text("key-name", own ? "You" : view.contact?.name ?? (loaded ? "Not saved" : ""));
      text("key-email", own ? this.session.identity?.publicKey.primaryUser.email ?? "" : view.contact?.email ?? "");
      text("verification-label", own
        ? "This is your own key from your identity vault."
        : `I compared it with ${view.contact?.name ?? "its owner"} in person, by phone or another way I trust, and every group matches.`);
      const compare = document.getElementById(`${slot}-compare`)!;
      compare.hidden = !loaded || own || unusable || verified;
      compare.textContent = `${view.contact || slot === "sender" ? "" : "To use this key once without saving it, check it first. "}Call or meet ${
        view.contact?.name ?? "its owner"} and ask them to read out their fingerprint. Do not ask by email, where the answer could be faked. If it does not match, do not use this key.`;
      // A card without a key has nothing to compare. One that is not saved yet needs its form first.
      const card = compare.closest<HTMLElement>(".key-card")!;
      const before = card.dataset.state;
      card.dataset.state = !loaded && !view.contact ? "empty" : view.contact || own ? "saved" : "unsaved";
      if (slot === "recipient") {
        const details = document.getElementById("recipient-key-details") as HTMLDetailsElement;
        if (card.dataset.state !== "saved") details.open = true;
        // Saved just now: comparing the fingerprint comes next.
        else if (before !== "saved") details.open = false;
        document.getElementById("contact-heading")!.textContent = own
          ? "This is your own key"
          : !view.contact ? "Add a contact"
          : verified || unusable || !loaded ? view.contact.name : `Is this really ${view.contact.name}\u2019s key?`;
        document.getElementById("message-target")!.textContent = loaded && !own && !verified
          ? "Their key must be verified first. Open them under Contacts."
          : loaded || view.contact ? "" : "Choose who to write to.";
      }
      view.save.form!.hidden = own || card.dataset.state === "empty";
      view.history.replaceChildren();
      const summary = document.createElement("p");
      summary.textContent = key ? `First seen: ${key.firstSeenAt}. Verified: ${key.verifiedAt ?? "not verified"}.` : "No saved key for this binding.";
      view.history.append(summary);
      for (const change of key?.changes ?? []) {
        const item = document.createElement("p");
        item.textContent = `${change.changedAt}: ${formatFingerprint(change.previousFingerprint)} -> ${formatFingerprint(change.fingerprint)}. Previous verification: ${change.previousVerifiedAt ?? "unverified"}.`;
        view.history.append(item);
      }
    }
  }

  private isVerified(slot: BindingSlot): boolean {
    const trust = slot === "recipient" ? this.session.recipientTrust : this.session.senderTrust;
    return isPublicKeyVerified(trust, this.fingerprint(slot));
  }

  private fingerprint(slot: BindingSlot): string | undefined {
    return slot === "recipient" ? this.session.recipientFingerprint : this.session.senderFingerprint;
  }

  private setKey(slot: BindingSlot, key?: openpgp.PublicKey, fingerprint?: string): void {
    if (slot === "recipient") this.session.setRecipientKey(key, fingerprint);
    else this.session.setSenderKey(key, fingerprint);
  }

  private setTrust(slot: BindingSlot, trust: ReturnType<typeof markPublicKeyVerified>): void {
    if (slot === "recipient") this.session.recipientTrust = trust;
    else this.session.senderTrust = trust;
  }
}
