// Changing the vault passphrase in the key manager. Races with other windows are in
// races.e2e.ts, and the rules for the vault itself in tests/changePassphrase.test.ts.
import type { Page } from "@playwright/test";
import { generateIdentityKey } from "../src/pgp/keys";
import {
  addContact, composeEncrypted, createIdentity, everythingThePageSaw, expect, openMail, PASSPHRASE, test, viewerFrame
} from "./fixtures";

const ME = "pavel@example.test";
const NEW = "a completely different one";
const NOT_CHANGED = "This window did not change your passphrase.";

async function submitChange(manager: Page, current: string, next: string, again = next): Promise<void> {
  await manager.locator("#advanced-key-options").evaluate((details: HTMLDetailsElement) => { details.open = true; });
  await manager.locator("#current-passphrase").fill(current);
  await manager.locator("#changed-passphrase").fill(next);
  await manager.locator("#confirm-passphrase").fill(again);
  await manager.locator("#change-passphrase").click();
}

const savedVault = (page: Page) => page.evaluate(() => new Promise<string>((resolve, reject) => {
  const open = indexedDB.open("gmail-e2ee-openpgp");
  open.onerror = () => reject(open.error);
  open.onsuccess = () => {
    const get = open.result.transaction("identity-vault").objectStore("identity-vault").get("default");
    get.onsuccess = () => { open.result.close(); resolve(JSON.stringify(get.result)); };
  };
}));

const typedSecrets = (page: Page) => page.locator('input[type="password"]').evaluateAll((inputs) =>
  (inputs as HTMLInputElement[]).map((input) => input.value).join(""));

async function unlock(manager: Page, passphrase: string): Promise<void> {
  await manager.locator("#vault-passphrase").fill(passphrase);
  await manager.locator("#vault-action").click();
}

test("the new passphrase opens the same identity, contacts and mail, and every window locks", async ({ context, extensionId }) => {
  const manager = await createIdentity(context, extensionId, "Pavel", ME);
  const alice = (await generateIdentityKey({ name: "Alice", email: "alice@example.test" })).toPublic().armor();
  await addContact(manager, alice, { verify: true });
  const other = await context.newPage();
  await other.goto(manager.url());
  await expect(other.locator("#vault-status")).toHaveText("Vault unlocked");
  const popup = await context.newPage();
  await popup.goto(`chrome-extension://${extensionId}/popup.html`);
  // Unlocked from the popup, so that its own "Unlocked." is there to become outdated.
  await popup.locator("#lock").click();
  await popup.locator("#unlock-passphrase").fill(PASSPHRASE);
  await popup.locator("#unlock").click();
  await expect(popup.locator("#popup-message")).toHaveText("Unlocked.");
  for (const page of [manager, other]) await expect(page.locator("#vault-status")).toHaveText("Vault unlocked");
  // Opened last, so that it stays in front: in a tab behind others, Chromium sometimes gives
  // a click on a new panel to the page around it.
  const mail = await openMail(context, ME, [ME]);
  await composeEncrypted(mail, "written to the first key");
  await mail.locator("#send").click();
  const reader = viewerFrame(mail);
  await expect(reader.locator("#viewer-text")).toHaveText("written to the first key");

  // With a retired key in the vault, so that both have to survive.
  await manager.locator("#advanced-key-options > summary").click();
  await manager.locator("#rotate-passphrase").fill(PASSPHRASE);
  await manager.locator("#rotate-key").click();
  await manager.locator("#confirm-vault-action").click();
  await expect(manager.locator("#operation-status")).toContainText("Key rotated");
  const fingerprint = (await manager.locator("#identity-fingerprint").textContent())!;
  const before = JSON.parse(await savedVault(manager));

  await submitChange(manager, PASSPHRASE, NEW);
  await expect(manager.locator("#operation-status")).toContainText("Vault passphrase changed, and everything is locked.");
  await expect(manager.locator("#operation-status")).toContainText("earlier backups still need the old one");
  for (const page of [manager, other]) await expect(page.locator("#vault-status")).toHaveText("Vault locked");
  await expect(popup.locator("#lock-status")).toHaveText("Locked");
  expect(await popup.locator("#popup-message").textContent()).toBe("");
  await expect(reader.locator("#viewer-text")).toBeHidden();
  await expect(manager.locator("#change-passphrase-form")).toBeHidden();
  await expect(manager.locator("#vault-passphrase")).toBeFocused();
  expect(await typedSecrets(manager)).toBe("");
  const after = JSON.parse(await savedVault(manager));
  expect(after.encryptedPrivateKey).not.toBe(before.encryptedPrivateKey);
  for (const field of ["fingerprint", "publicKeyArmored", "retiredFingerprints"]) expect(after[field]).toEqual(before[field]);

  // The old passphrase is refused everywhere, and the new one opens everything again, without a reload.
  await popup.locator("#unlock-passphrase").fill(PASSPHRASE);
  await popup.locator("#unlock").click();
  await expect(popup.locator("#popup-message")).toContainText("Unable to unlock");
  await popup.locator("#unlock-passphrase").fill(NEW);
  await popup.locator("#unlock").click();
  await expect(popup.locator("#lock-status")).toHaveText("Unlocked");
  for (const page of [manager, other]) await expect(page.locator("#identity-fingerprint")).toHaveText(fingerprint);
  await expect(reader.locator("#viewer-text")).toHaveText("written to the first key");
  await manager.locator("#recipient-contact").selectOption({ index: 1 });
  await expect(manager.locator("#recipient-trust-status")).toHaveText("Verified contact");
  await composeEncrypted(mail, "written afterwards");
  await mail.locator("#send").click();
  await expect(viewerFrame(mail, 1).locator("#viewer-text")).toHaveText("written afterwards");
  const seen = await everythingThePageSaw(mail);
  for (const secret of [PASSPHRASE, NEW]) expect(seen).not.toContain(secret);
});

test("nothing changes unless the current passphrase is right and the new one is confirmed", async ({ context, extensionId }) => {
  const manager = await createIdentity(context, extensionId, "Pavel", ME);
  const before = await savedVault(manager);
  const refusals: { typed: [string, string, string]; field: string; says: string }[] = [
    { typed: ["", "", ""], field: "current-passphrase", says: "Enter the passphrase." },
    { typed: [PASSPHRASE, "", ""], field: "changed-passphrase", says: "Enter the passphrase." },
    { typed: [PASSPHRASE, "short", "short"], field: "changed-passphrase", says: "The passphrase must have at least 12 characters." },
    { typed: [PASSPHRASE, NEW, `${NEW}!`], field: "confirm-passphrase", says: "The two new passphrases are not the same." },
    { typed: [PASSPHRASE, PASSPHRASE, PASSPHRASE], field: "changed-passphrase", says: "Choose a passphrase that is different from the current one." }
  ];
  // How far down the form each field and the button are, and how tall.
  const layout = () => manager.locator("#change-passphrase-form").evaluate((form) =>
    [...form.querySelectorAll("input, button")].map((control) => {
      const { top, height } = control.getBoundingClientRect();
      return [top - form.getBoundingClientRect().top, height].map(Math.round).join("+");
    }));
  await manager.locator("#advanced-key-options > summary").click();
  const [level] = await layout();
  for (const { typed, field, says } of refusals) {
    await submitChange(manager, ...typed);
    // A message of any length moves nothing out of line.
    expect(await layout()).toEqual([level, level, level, level]);
    await expect(manager.locator(`#${field}`)).toHaveAccessibleDescription(says);
    await expect(manager.locator(`#${field}`)).toBeFocused();
    await expect(manager.locator(`#${field}`)).toHaveAttribute("aria-invalid", "true");
  }
  // Correcting either new field takes the message about them away.
  await submitChange(manager, PASSPHRASE, NEW, `${NEW}!`);
  await expect(manager.locator(".field-problem")).toHaveCount(1);
  await manager.locator("#changed-passphrase").press("End");
  await manager.locator("#changed-passphrase").pressSequentially("!");
  await expect(manager.locator(".field-problem")).toHaveCount(0);

  // However far the page is scrolled, both the message and the status line are in view.
  await manager.setViewportSize({ width: 1280, height: 400 });
  await manager.locator("#change-passphrase-form").evaluate((form) => form.scrollIntoView({ block: "start" }));
  await submitChange(manager, "not the right passphrase", NEW);
  const wrong = "This is not the current passphrase. Nothing was changed.";
  await expect(manager.locator("#current-passphrase")).toHaveAccessibleDescription(wrong);
  await expect(manager.getByText(wrong)).toBeInViewport({ ratio: 1 });
  await expect(manager.locator("#operation-status")).toBeInViewport({ ratio: 1 });
  await expect(manager.locator("#operation-status")).toHaveText(`The current passphrase was not right. ${NOT_CHANGED}`);
  await expect(manager.locator("#current-passphrase")).toHaveAttribute("aria-invalid", "true");
  await expect(manager.locator(".field-problem")).toHaveCount(1);
  expect(await layout()).toEqual([level, level, level, level]);
  await expect(manager.locator("#current-passphrase")).toBeFocused();
  expect(await typedSecrets(manager)).toBe("");
  await expect(manager.locator("#vault-status")).toHaveText("Vault unlocked");
  expect(await savedVault(manager)).toBe(before);
  // It goes away as soon as the user tries again.
  await manager.locator("#current-passphrase").pressSequentially("b");
  await expect(manager.locator(".field-problem")).toHaveCount(0);
});

test("a save that fails leaves the old passphrase in force and nothing locked", async ({ context, extensionId }) => {
  const manager = await createIdentity(context, extensionId, "Pavel", ME);
  const before = await savedVault(manager);
  await manager.evaluate(() => {
    const put = IDBObjectStore.prototype.put;
    IDBObjectStore.prototype.put = function () {
      IDBObjectStore.prototype.put = put;
      throw new DOMException("No room.", "QuotaExceededError");
    };
  });
  await submitChange(manager, PASSPHRASE, NEW);
  await expect(manager.locator("#operation-status")).toContainText("Unable to save the identity vault.");
  await expect(manager.locator("#operation-status")).toContainText(NOT_CHANGED);
  // The passphrase was right, so its field is not blamed.
  await expect(manager.locator(".field-problem")).toHaveCount(0);
  await expect(manager.locator("#vault-status")).toHaveText("Vault unlocked");
  expect(await savedVault(manager)).toBe(before);
  expect(await typedSecrets(manager)).toBe("");

  // The same form works once there is room again.
  await submitChange(manager, PASSPHRASE, NEW);
  await expect(manager.locator("#operation-status")).toContainText("Vault passphrase changed");
  await unlock(manager, NEW);
  await expect(manager.locator("#vault-status")).toHaveText("Vault unlocked");
});

test("if the other windows cannot be locked, it says that the passphrase did change", async ({ context, extensionId }) => {
  const manager = await createIdentity(context, extensionId, "Pavel", ME);
  await manager.evaluate(() => {
    const area = chrome.storage.session as unknown as Record<"set" | "remove", () => Promise<void>>;
    area.set = area.remove = async () => { throw new Error("Unavailable."); };
  });
  await submitChange(manager, PASSPHRASE, NEW);
  await expect(manager.locator("#operation-status")).toContainText("Vault passphrase changed, but other windows could not be locked.");
  await expect(manager.locator("#operation-status")).not.toContainText(NOT_CHANGED);
  await expect(manager.locator("#identity-summary")).toBeHidden();
  const popup = await context.newPage();
  await popup.goto(`chrome-extension://${extensionId}/popup.html`);
  await popup.locator("#lock").click();
  await popup.locator("#unlock-passphrase").fill(NEW);
  await popup.locator("#unlock").click();
  await expect(popup.locator("#lock-status")).toHaveText("Unlocked");
});
