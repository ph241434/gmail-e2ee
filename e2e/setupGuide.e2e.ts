// The first-time guide and the contact list of the key manager.
import type { Page } from "@playwright/test";
import { addContact, createIdentity, expect, ownPublicKey, PASSPHRASE, test } from "./fixtures";

const currentStep = (page: Page) => page.locator('#setup-guide [aria-current="step"]');

test("a new user is led from the identity to a verified contact", async ({ context, extensionId, otherUser }) => {
  const bob = await createIdentity(otherUser.context, otherUser.extensionId, "Bob", "bob@example.test");
  const bobKey = await ownPublicKey(bob);

  const manager = await context.newPage();
  await manager.goto(`chrome-extension://${extensionId}/options.html`);
  await expect(currentStep(manager)).toContainText("Create your identity");
  await expect(manager.locator("#data-notice")).toBeVisible();
  await expect(manager.locator("#contacts-section")).toBeHidden();
  await manager.locator("#go-to-restore").click();
  await expect(manager.locator("#restore-file")).toBeFocused();

  await manager.locator("#identity-name").fill("Alice");
  await manager.locator("#identity-email").fill("alice@example.test");
  await manager.locator("#vault-passphrase").fill(PASSPHRASE);
  await manager.locator("#vault-action").click();
  await expect(currentStep(manager)).toContainText("Download a backup");
  await expect(manager.locator("#data-notice")).toBeHidden();

  await manager.locator("#guide-to-backup").click();
  await expect(manager.locator("#backup-passphrase")).toBeFocused();
  await manager.locator("#backup-passphrase").fill(PASSPHRASE);
  await Promise.all([manager.waitForEvent("download"), manager.locator("#download-backup").click()]);
  await expect(currentStep(manager)).toContainText("Add a contact");

  await manager.locator("#guide-to-contact").click();
  await expect(manager.locator("#recipient-public-key")).toBeFocused();
  await expect(manager.locator("#recipient-public-key")).toHaveValue("");
  await manager.locator("#recipient-public-key").fill(bobKey);
  await manager.locator("#import-recipient-key").click();
  await manager.locator("#recipient-save-contact").click();
  await expect(currentStep(manager)).toContainText("Compare fingerprints");

  // From another card, the guide brings back the contact that still has to be checked.
  await manager.locator("#contact-list button", { hasText: "You" }).click();
  await expect(manager.locator("#recipient-trust-status")).toHaveText("Your key");
  await expect(manager.locator("#recipient-compare")).toBeHidden();
  await manager.locator("#guide-to-verify").click();
  await expect(manager.locator("#recipient-key-name")).toHaveText("Bob");
  await expect(manager.locator("#recipient-compare")).toBeVisible();
  await expect(manager.locator("#recipient-fingerprint")).toHaveText((await bob.locator("#identity-fingerprint").textContent())!);
  await manager.locator("#verify-recipient-key").click();
  await expect(manager.locator("#guide-finished")).toBeVisible();
  await expect(manager.locator("#recipient-compare")).toBeHidden();
  await expect(manager.locator("#contact-list button", { hasText: "Bob" })).toContainText("Verified");

  // Hiding the guide is remembered, and can be undone.
  await manager.locator("#hide-guide").click();
  await manager.reload();
  await expect(manager.locator("#show-guide")).toBeVisible();
  await expect(manager.locator("#setup-guide")).toBeHidden();
  await manager.locator("#show-guide").click();
  await expect(manager.locator("#guide-finished")).toBeVisible();

  // A backup of the old key does not count for a new one.
  await manager.locator("#advanced-key-options > summary").click();
  await manager.locator("#rotate-passphrase").fill(PASSPHRASE);
  await manager.locator("#rotate-key").click();
  await manager.locator("#confirm-vault-action").click();
  await expect(manager.locator("#operation-status")).toContainText("Key rotated");
  await expect(currentStep(manager)).toContainText("Download a backup");
});

test("a contact's name is shown as text, and the list follows a withdrawn verification", async ({ context, extensionId, otherUser }) => {
  const name = "<img src=x> Bob";
  const bob = await createIdentity(otherUser.context, otherUser.extensionId, "Bob", "bob@example.test");
  const manager = await createIdentity(context, extensionId, "Alice", "alice@example.test");
  await addContact(manager, await ownPublicKey(bob), { verify: true });
  await manager.locator("#recipient-contact-name").fill(name);
  await manager.locator("#recipient-save-contact").click();
  const row = manager.locator("#contact-list button", { hasText: "bob@example.test" });
  await expect(row.locator(".contact-name")).toHaveText(name);
  await expect(manager.locator("#contact-list img")).toHaveCount(0);
  await expect(row.locator(".contact-state")).toHaveText("Verified");
  await manager.locator("#verify-recipient-key").click();
  await expect(row.locator(".contact-state")).toHaveText("Not verified");
});
