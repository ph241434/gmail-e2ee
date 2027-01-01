// The first-time guide and the contact list of the key manager.
import type { Page } from "@playwright/test";
import { addContact, createIdentity, expect, goHome, importContactKey, openSetting, ownPublicKey, PASSPHRASE, test } from "./fixtures";

const nextStep = (page: Page) => page.locator("#setup-next");
const row = (page: Page, who: string) => page.locator("#contact-list button", { hasText: who });

test("a new user is led from the identity to a verified contact", async ({ context, extensionId, otherUser }) => {
  const bob = await createIdentity(otherUser.context, otherUser.extensionId, "Bob", "bob@example.test");
  const bobKey = await ownPublicKey(bob);

  const manager = await context.newPage();
  await manager.goto(`chrome-extension://${extensionId}/options.html`);
  await expect(manager.locator("#home-heading")).toHaveText("Create your identity");
  await expect(manager.locator("#data-notice")).toBeVisible();
  await expect(manager.locator("#contacts-section")).toBeHidden();
  await expect(nextStep(manager)).toBeHidden();
  await manager.locator("#go-to-restore").click();
  await expect(manager.locator("#restore-file")).toBeFocused();
  await goHome(manager);

  await manager.locator("#identity-name").fill("Alice");
  await manager.locator("#identity-email").fill("alice@example.test");
  await manager.locator("#vault-passphrase").fill(PASSPHRASE);
  await manager.locator("#vault-action").click();
  await expect(manager.locator("#home-heading")).toHaveText("Alice");
  await expect(manager.locator("#data-notice")).toBeHidden();
  await expect(nextStep(manager)).toContainText("download a backup");

  await manager.locator("#setup-next-action").click();
  await expect(manager.locator("#backup-passphrase")).toBeFocused();
  await manager.locator("#backup-passphrase").fill(PASSPHRASE);
  await Promise.all([manager.waitForEvent("download"), manager.locator("#download-backup").click()]);
  await expect(manager.locator("#operation-status")).toContainText("Backup downloaded");
  await goHome(manager);
  await expect(nextStep(manager)).toContainText("add a contact");

  await manager.locator("#setup-next-action").click();
  await expect(manager.locator("#contact-heading")).toHaveText("Add a contact");
  await expect(manager.locator("#recipient-public-key")).toBeFocused();
  await expect(manager.locator("#recipient-public-key")).toHaveValue("");
  await importContactKey(manager, bobKey);
  await manager.locator("#recipient-save-contact").click();
  await expect(manager.locator("#contact-heading")).toHaveText("Is this really Bob\u2019s key?");
  await goHome(manager);
  await expect(row(manager, "Bob")).toContainText("Not verified");
  await expect(nextStep(manager)).toContainText("compare fingerprints");

  await manager.locator("#setup-next-action").click();
  await expect(manager.locator("#recipient-compare")).toBeVisible();
  await expect(manager.locator("#recipient-fingerprint")).toHaveText((await bob.locator("#identity-fingerprint").textContent())!);
  await manager.locator("#verify-recipient-key").click();
  await expect(manager.locator("#contact-heading")).toHaveText("Bob");
  await expect(manager.locator("#recipient-compare")).toBeHidden();
  await goHome(manager);
  await expect(row(manager, "Bob")).not.toContainText("Not verified");
  await expect(nextStep(manager)).toContainText("Encrypt with Gmail E2EE");

  // Hiding the last hint is remembered, but a new key asks for a new backup.
  await manager.locator("#setup-next-action").click();
  await expect(nextStep(manager)).toBeHidden();
  await manager.reload();
  await expect(row(manager, "Bob")).toBeVisible();
  await expect(nextStep(manager)).toBeHidden();
  await openSetting(manager, "rotate-passphrase");
  await manager.locator("#rotate-passphrase").fill(PASSPHRASE);
  await manager.locator("#rotate-key").click();
  await manager.locator("#confirm-vault-action").click();
  await expect(manager.locator("#operation-status")).toContainText("Key rotated");
  await goHome(manager);
  await expect(nextStep(manager)).toContainText("download a backup");
});

test("leaving a view clears what was typed there, the browser's Back button works, and a lock returns to the first view", async ({ context, extensionId }) => {
  const manager = await createIdentity(context, extensionId, "Alice", "alice@example.test");
  await openSetting(manager, "backup-passphrase");
  await manager.locator("#backup-passphrase").fill(PASSPHRASE);
  await manager.goBack();
  await expect(manager.locator("#home-view")).toBeVisible();
  await expect(manager.locator("#settings-view")).toBeHidden();
  await expect(manager.locator("#home-heading")).toBeFocused();
  expect(await manager.locator("#backup-passphrase").inputValue()).toBe("");

  await openSetting(manager, "export-passphrase");
  await manager.locator("#vault-action").click();
  await expect(manager.locator("#vault-status")).toHaveText("Vault locked");
  await expect(manager.locator("#settings-view")).toBeHidden();
  await expect(manager.locator("#vault-passphrase")).toBeFocused();
});

test("a contact's name is shown as text, and the list follows a withdrawn verification", async ({ context, extensionId, otherUser }) => {
  const name = "<img src=x> Bob";
  const bob = await createIdentity(otherUser.context, otherUser.extensionId, "Bob", "bob@example.test");
  const manager = await createIdentity(context, extensionId, "Alice", "alice@example.test");
  await addContact(manager, await ownPublicKey(bob), { verify: true });
  await manager.locator("#recipient-key-details > summary").click();
  await manager.locator("#recipient-contact-name").fill(name);
  await manager.locator("#recipient-save-contact").click();
  await expect(manager.locator("#operation-status")).toContainText("Contact saved");
  await goHome(manager);
  const contact = row(manager, "Bob");
  await expect(contact.locator(".contact-name")).toHaveText(name);
  await expect(manager.locator("#contact-list img")).toHaveCount(0);
  await expect(contact.locator(".row-state")).not.toHaveText("Not verified");
  await contact.click();
  await manager.locator("#verify-recipient-key").click();
  await expect(manager.locator("#recipient-trust-status")).toHaveText("Unverified");
  await goHome(manager);
  await expect(contact.locator(".row-state")).toHaveText("Not verified");
});
