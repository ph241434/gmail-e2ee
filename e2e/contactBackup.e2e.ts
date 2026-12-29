// Backing up and restoring contacts through the key manager, with real files. The merge rules
// themselves are covered in tests/contactBackup.test.ts.
import type { Page } from "@playwright/test";
import { IDBFactory } from "fake-indexeddb";
import * as openpgp from "openpgp";
import { readFile } from "node:fs/promises";
import { fileURLToPath } from "node:url";
import { createIdentityBackup } from "../src/pgp/identityBackup";
import { createIdentityVault } from "../src/pgp/identityVault";
import { generateIdentityKey } from "../src/pgp/keys";
import { ContactStore } from "../src/storage/contactStorage";
import { addContact, createIdentity, expect, PASSPHRASE, test } from "./fixtures";

const PAVEL = "pavel@example.test";
const ALICE = { name: "Alice", email: "alice@example.test" };
const BOB = { name: "Bob", email: "bob@example.test" };
const VERSION_1 = fileURLToPath(new URL("../tests/fixtures/identity-backup-v1.json", import.meta.url));

const newKey = async (person: typeof ALICE) => (await generateIdentityKey(person)).toPublic().armor();
const status = (page: Page) => page.locator("#operation-status");
const contactList = (page: Page) => page.locator("#recipient-contact option");

function openBackupOptions(manager: Page): Promise<void> {
  return manager.locator("#backup-options").evaluate((details: HTMLDetailsElement) => { details.open = true; });
}

async function downloadBackup(manager: Page): Promise<string> {
  await openBackupOptions(manager);
  await manager.locator("#backup-passphrase").fill(PASSPHRASE);
  const download = manager.waitForEvent("download");
  await manager.locator("#download-backup").click();
  const text = await readFile(await (await download).path(), "utf8");
  await expect(status(manager)).toContainText("Backup downloaded");
  return text;
}

/** Fills in the restore form and agrees to replace the identity that is saved in this browser. */
async function startRestore(manager: Page, file: string | { text: string }, passphrase = PASSPHRASE): Promise<void> {
  // An operation that is still ending ignores the form, and clears the passphrase typed into it.
  await expect(manager.locator("#app")).toHaveAttribute("aria-busy", "false");
  await openBackupOptions(manager);
  await manager.locator("#restore-file").setInputFiles(typeof file === "string" ? file
    : { name: "backup.json", mimeType: "application/json", buffer: Buffer.from(file.text) });
  await manager.locator("#restore-passphrase").fill(passphrase);
  await manager.locator("#restore-backup").click();
  // A closed dialog keeps its text, and so does the status line. Neither may pass for a new one.
  await expect(manager.locator("#vault-confirmation[open] #confirmation-title")).toHaveText("Replace vault?");
  await status(manager).evaluate((line) => { line.textContent = ""; });
  await manager.locator("#confirm-vault-action").click();
}

async function agreeToContacts(manager: Page): Promise<string> {
  await expect(manager.locator("#confirmation-title")).toHaveText("Restore contacts too?");
  const message = await manager.locator("#confirmation-message").innerText();
  await manager.locator("#confirm-vault-action").click();
  return message;
}

test("contacts and their verification come back in another browser", async ({ user, otherUser }) => {
  const manager = await createIdentity(user.context, user.extensionId, "Pavel", PAVEL);
  await addContact(manager, await newKey(ALICE), { verify: true });
  const fingerprint = await manager.locator("#recipient-fingerprint").textContent();
  const backup = await downloadBackup(manager);
  for (const hidden of [ALICE.email, PAVEL, "PUBLIC KEY"]) expect(backup).not.toContain(hidden);

  const other = await createIdentity(otherUser.context, otherUser.extensionId, "Someone else", "else@example.test");
  await addContact(other, await newKey(BOB), { verify: false });
  await startRestore(other, { text: backup });
  const message = await agreeToContacts(other);
  expect(message).toContain(`trusted as verified (1):`);
  expect(message).toContain(`Alice\n${ALICE.email}`);
  await expect(status(other)).toHaveText("Backup restored and unlocked. 1 contact added.");
  await expect(other.locator("#identity-user-id")).toContainText(PAVEL);
  await expect(contactList(other)).toHaveText(["Unsaved key", `Alice (${ALICE.email})`, `Bob (${BOB.email})`]);
  await other.locator("#recipient-contact").selectOption({ label: `Alice (${ALICE.email})` });
  await expect(other.locator("#recipient-trust-status")).toHaveText("Verified contact");
  await expect(other.locator("#recipient-fingerprint")).toHaveText(fingerprint!);
});

test("a key revoked after the backup was made stays revoked when it is restored", async ({ context, extensionId }) => {
  const manager = await createIdentity(context, extensionId, "Pavel", PAVEL);
  const alice = await generateIdentityKey(ALICE);
  await addContact(manager, alice.toPublic().armor(), { verify: true });
  const backup = await downloadBackup(manager);

  await manager.locator("#recipient-public-key").fill((await openpgp.revokeKey({ key: alice, format: "object" })).publicKey.armor());
  await manager.locator("#import-recipient-key").click();
  await expect(status(manager)).toContainText("Revocation saved");

  await startRestore(manager, { text: backup });
  await expect(status(manager)).toContainText("Backup restored and unlocked. 0 contacts added. Different in the backup, and kept as saved here: alice@example.test");
  await manager.locator("#recipient-contact").selectOption({ index: 1 });
  await expect(manager.locator("#recipient-trust-status")).toHaveText("Key revoked");

  // Even with the contact gone, its key does not come back as a trusted one.
  if (!await manager.locator("#recipient-key-details").evaluate((details: HTMLDetailsElement) => details.open)) {
    await manager.locator("#recipient-key-details > summary").click();
  }
  await manager.locator("#recipient-delete-contact").click();
  await manager.locator("#confirm-vault-action").click();
  await expect(status(manager)).toContainText("Contact deleted");
  await startRestore(manager, { text: backup });
  expect(await agreeToContacts(manager)).toContain("because the owner withdrew the key or this address (1):");
  await expect(status(manager)).toContainText("1 contact added");
  await manager.locator("#recipient-contact").selectOption({ index: 1 });
  await expect(manager.locator("#recipient-trust-status")).toHaveText("Key revoked");
  await expect(manager.locator("#verify-recipient-key")).toBeDisabled();
});

test("a key its owner has changed is updated from the backup after asking", async ({ user, otherUser }) => {
  const manager = await createIdentity(user.context, user.extensionId, "Pavel", PAVEL);
  const key = await generateIdentityKey(ALICE);
  await addContact(manager, key.toPublic().armor(), { verify: true });
  const before = await downloadBackup(manager);

  const other = await createIdentity(otherUser.context, otherUser.extensionId, "Someone else", "else@example.test");
  await startRestore(other, { text: before });
  await agreeToContacts(other);
  await expect(status(other)).toContainText("1 contact added");
  const changed = await key.addSubkey({ type: "ecc", curve: "curve25519Legacy" } as never);
  changed.subkeys[0] = await changed.subkeys[0].revoke(changed.keyPacket as never);
  await other.locator("#recipient-contact").selectOption({ index: 1 });
  await expect(other.locator("#recipient-trust-status")).toHaveText("Verified contact");
  await other.locator("#recipient-key-details").evaluate((details: HTMLDetailsElement) => { details.open = true; });
  await other.locator("#recipient-public-key").fill(changed.toPublic().armor());
  await other.locator("#import-recipient-key").click();
  await expect(status(other)).toContainText("Contact key loaded");

  await startRestore(manager, { text: await downloadBackup(other) });
  expect(await agreeToContacts(manager)).toContain("The owner has cancelled part of the key saved here");
  await expect(status(manager)).toContainText("0 contacts added. Key updated, because its owner cancelled part of it: alice@example.test");
  await manager.locator("#recipient-contact").selectOption({ index: 1 });
  await expect(manager.locator("#recipient-trust-status")).toHaveText("Verified contact");
  await manager.locator("#encrypt").click();
  await expect(manager.locator("#encrypted-package")).toHaveValue(/END PGP MESSAGE/);
  const message = await openpgp.readMessage({ armoredMessage: await manager.locator("#encrypted-package").inputValue() });
  const recipients = message.getEncryptionKeyIDs().map((id) => id.toHex());
  expect(recipients).toContain(changed.subkeys[1].getKeyID().toHex());
  expect(recipients).not.toContain(changed.subkeys[0].getKeyID().toHex());
});

test("every contact is listed by itself before it is restored, and the buttons stay in view", async ({ context, extensionId }) => {
  const manager = await createIdentity(context, extensionId, "Pavel", PAVEL);
  const { vault } = await createIdentityVault({ name: "Pavel", email: PAVEL }, PASSPHRASE);
  const store = new ContactStore(new IDBFactory());
  const people = [
    ...Array.from({ length: 24 }, (_, index) => ({ name: `Person ${index + 10}`, email: `person${index + 10}@example.test` })),
    { name: "Bob (bob@example.test), Carol", email: "someone@example.test" }, { name: "Zed\u202e", email: "zed@example.test" }
  ];
  for (const person of people) {
    const { id, revision, key } = await store.create(person.name, person.email, await newKey({ ...person, name: "Name" }));
    await store.setVerified(id, revision, key.fingerprint, true);
  }
  await startRestore(manager, { text: await createIdentityBackup(vault, PASSPHRASE, await store.exportBackup()) });
  await expect(manager.locator("#confirmation-title")).toHaveText("Restore contacts too?");
  await expect(manager.locator("#confirmation-message")).toContainText(`(${people.length})`);
  const shown = people.map(({ name, email }) => ({ name: name.replace("\u202e", "\ufffd"), email }))
    .sort((left, right) => left.name.localeCompare(right.name));
  await expect(manager.locator(".contact-names .contact-name")).toHaveText(shown.map(({ name }) => name));
  await expect(manager.locator(".contact-names .contact-email")).toHaveText(shown.map(({ email }) => email));
  await expect(manager.locator("#confirm-vault-action")).toBeInViewport({ ratio: 1 });
  await manager.locator(".contact-names li").last().scrollIntoViewIfNeeded();
  await expect(manager.locator(".contact-names li").last()).toBeInViewport({ ratio: 1 });
  await expect(manager.locator("#confirm-vault-action")).toBeInViewport({ ratio: 1 });
});

test("an older copy of a key is used without a subkey its owner has cancelled, also unsaved", async ({ context, extensionId }) => {
  const manager = await createIdentity(context, extensionId, "Pavel", PAVEL);
  const key = await generateIdentityKey(ALICE);
  const old = key.toPublic().armor();
  const changed = await key.addSubkey({ type: "ecc", curve: "curve25519Legacy" } as never);
  changed.subkeys[0] = await changed.subkeys[0].revoke(changed.keyPacket as never);
  await addContact(manager, changed.toPublic().armor(), { verify: false });
  await manager.locator("#recipient-delete-contact").click();
  await manager.locator("#confirm-vault-action").click();
  await expect(status(manager)).toContainText("Contact deleted");

  await manager.locator("#recipient-public-key").fill(old);
  await manager.locator("#import-recipient-key").click();
  await expect(status(manager)).toContainText("imported");
  await manager.locator("#verify-recipient-key").click();
  await expect(manager.locator("#recipient-trust-status")).toHaveText("Verified this session");
  await manager.locator("#encrypt").click();
  await expect(manager.locator("#encrypted-package")).toHaveValue(/END PGP MESSAGE/);
  const message = await openpgp.readMessage({ armoredMessage: await manager.locator("#encrypted-package").inputValue() });
  const recipients = message.getEncryptionKeyIDs().map((id) => id.toHex());
  expect(recipients).toContain(changed.subkeys[1].getKeyID().toHex());
  expect(recipients).not.toContain(changed.subkeys[0].getKeyID().toHex());
});

test("a backup from before contacts were included restores, and leaves contacts alone", async ({ context, extensionId }) => {
  const manager = await createIdentity(context, extensionId, "Pavel", PAVEL);
  await addContact(manager, await newKey(ALICE), { verify: true });
  await startRestore(manager, VERSION_1, "synthetic version 1 backup");
  await expect(status(manager)).toHaveText("Backup restored and unlocked. This older backup holds no contacts, so the contacts saved here were not changed.");
  await expect(manager.locator("#identity-user-id")).toContainText("vera@example.test");
  await manager.locator("#recipient-contact").selectOption({ index: 1 });
  await expect(manager.locator("#recipient-trust-status")).toHaveText("Verified contact");
});

test("a wrong passphrase, a changed file or a cancelled restore changes nothing", async ({ user, otherUser }) => {
  const manager = await createIdentity(user.context, user.extensionId, "Pavel", PAVEL);
  await addContact(manager, await newKey(ALICE), { verify: true });
  await openBackupOptions(manager);
  await manager.locator("#backup-passphrase").fill("not the right passphrase");
  await manager.locator("#download-backup").click();
  await expect(manager.locator("#backup-passphrase-problem")).toContainText("No backup was made");
  const backup = await downloadBackup(manager);

  const other = await createIdentity(otherUser.context, otherUser.extensionId, "Someone else", "else@example.test");
  const unchanged = async () => {
    await expect(other.locator("#identity-user-id")).toContainText("else@example.test");
    await expect(contactList(other)).toHaveText(["Unsaved key"]);
  };
  await startRestore(other, { text: backup }, "not the right passphrase");
  await expect(status(other)).toContainText("Unable to unlock");
  await unchanged();

  const parsed = JSON.parse(backup);
  const middle = Math.floor(parsed.sealed.length / 2);
  parsed.sealed = `${parsed.sealed.slice(0, middle)}${parsed.sealed[middle] === "A" ? "B" : "A"}${parsed.sealed.slice(middle + 1)}`;
  await startRestore(other, { text: JSON.stringify(parsed) });
  await expect(status(other)).toContainText("Unable to unlock");
  await unchanged();

  await startRestore(other, { text: backup });
  await expect(other.locator("#confirmation-title")).toHaveText("Restore contacts too?");
  await other.locator('#vault-confirmation button[value="cancel"]').click();
  await expect(status(other)).toHaveText("Nothing was restored.");
  await unchanged();
  await other.reload();
  await unchanged();
});
