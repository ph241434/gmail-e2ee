// The message about a missing or too short passphrase. The browser's own message rewrote itself
// with every character typed, so the page shows one of its own instead. The rule is unchanged.
import type { Page } from "@playwright/test";
import { createIdentity, expect, PASSPHRASE, test } from "./fixtures";

const TOO_SHORT = "The passphrase must have at least 12 characters.";

/** Records every rejected field, to tell later whether the browser's own message was left to appear. */
async function watchBrowserMessages(page: Page): Promise<void> {
  await page.evaluate(() => {
    const rejected: Event[] = [];
    (window as unknown as { rejected: Event[] }).rejected = rejected;
    window.addEventListener("invalid", (event) => rejected.push(event), true);
  });
}
/** The answer is worked out here, not while recording: this listener runs before the page's own handler for the field. */
const browserMessages = (page: Page) => page.evaluate(() => (window as unknown as { rejected: Event[] }).rejected
  .filter((event) => !event.defaultPrevented)
  .map((event) => (event.target as HTMLElement).id));

async function expectOneMessage(page: Page, selector: string, text: string): Promise<void> {
  const input = page.locator(selector);
  await expect(page.locator(".field-problem")).toHaveText([text]);
  await expect(page.locator(".field-problem")).toHaveAttribute("role", "alert");
  await expect(input).toHaveAttribute("aria-invalid", "true");
  await expect(input).toHaveAccessibleDescription(text);
  await expect(input).toBeFocused();
}

/** Types up to one character short of the minimum, checking after each that nothing is said. */
async function typeWithoutBeingInterrupted(page: Page, selector: string): Promise<void> {
  const input = page.locator(selector);
  for (let length = (await input.inputValue()).length; length < 11; length++) {
    await page.keyboard.type("x");
    await expect(page.locator(".field-problem")).toHaveCount(0);
    await expect(input).not.toHaveAttribute("aria-invalid");
    await expect(input).not.toHaveAttribute("aria-describedby");
  }
}

test("the popup explains a short passphrase once per attempt, and stays quiet while typing", async ({ context, extensionId, background }) => {
  await createIdentity(context, extensionId, "Pavel", "pavel@example.test");
  const popup = await context.newPage();
  await popup.goto(`chrome-extension://${extensionId}/popup.html`);
  await popup.locator("#lock").click();
  await watchBrowserMessages(popup);
  const field = "#unlock-passphrase";
  const unlock = popup.locator("#unlock");

  await unlock.click();
  await expectOneMessage(popup, field, "Enter the passphrase.");
  await popup.keyboard.type("short");
  await expect(popup.locator(".field-problem")).toHaveCount(0);
  await popup.keyboard.press("Enter");
  await expectOneMessage(popup, field, TOO_SHORT);
  // Asking again does not pile messages up.
  await unlock.click();
  await expectOneMessage(popup, field, TOO_SHORT);
  await typeWithoutBeingInterrupted(popup, field);

  // The rule itself still holds: 11 characters are refused without trying them, 12 are tried.
  await popup.keyboard.press("Enter");
  await expectOneMessage(popup, field, TOO_SHORT);
  await expect(popup.locator("#popup-message")).toHaveText("Locked.");
  await popup.keyboard.type("x");
  await popup.keyboard.press("Enter");
  await expect(popup.locator("#popup-message")).toContainText("Unable to unlock");
  await expect(popup.locator("#lock-status")).toHaveText("Locked");
  expect(await browserMessages(popup)).toEqual([]);

  // A message left standing goes away when another window unlocks.
  await unlock.click();
  await expectOneMessage(popup, field, "Enter the passphrase.");
  const other = await context.newPage();
  await other.goto(`chrome-extension://${extensionId}/popup.html`);
  await other.locator(field).fill(PASSPHRASE);
  await other.locator("#unlock").click();
  await expect(popup.locator("#lock-status")).toHaveText("Unlocked");
  await popup.locator("#lock").click();
  await expect(popup.locator(field)).toBeVisible();
  await expect(popup.locator(".field-problem")).toHaveCount(0);
  await popup.locator(field).fill(PASSPHRASE);
  await unlock.click();
  await expect(popup.locator("#lock-status")).toHaveText("Unlocked");
  void background;
});

test("the key manager does the same when creating an identity, after the browser's checks of the other fields", async ({ context, extensionId }) => {
  const manager = await context.newPage();
  await manager.goto(`chrome-extension://${extensionId}/options.html`);
  await expect(manager.locator("#vault-action")).toBeEnabled();
  await watchBrowserMessages(manager);
  const field = "#vault-passphrase";

  // With an earlier field missing, the browser still takes the user there first.
  await manager.locator(field).fill("short");
  await manager.locator("#vault-action").click();
  await expect(manager.locator("#identity-name")).toBeFocused();
  expect(await browserMessages(manager)).toEqual(["identity-name", "identity-email"]);

  await manager.locator("#identity-name").fill("Pavel");
  await manager.locator("#identity-email").fill("pavel@example.test");
  await manager.locator(field).pressSequentially("!");
  await manager.locator("#vault-action").click();
  await expectOneMessage(manager, field, TOO_SHORT);
  await typeWithoutBeingInterrupted(manager, field);
  await manager.keyboard.press("Enter");
  await expectOneMessage(manager, field, TOO_SHORT);
  await expect(manager.locator("#vault-status")).toHaveText("No saved identity");
  await manager.locator(field).fill(PASSPHRASE);
  await manager.locator("#vault-action").click();
  await expect(manager.locator("#vault-status")).toHaveText("Vault unlocked");
  expect(await browserMessages(manager)).toEqual(["identity-name", "identity-email"]);
});

test("every passphrase field in the key manager is covered, and clearing the fields clears the messages", async ({ context, extensionId }) => {
  const manager = await createIdentity(context, extensionId, "Pavel", "pavel@example.test");
  await manager.evaluate(() => { for (const details of document.querySelectorAll("details")) details.open = true; });
  const fields = await manager.locator('input[type="password"][minlength]').evaluateAll((inputs) => (inputs as HTMLInputElement[]).map((input) => {
    // Disabled while unlocked, and the browser checks only fields that are in use.
    const { disabled } = input;
    input.disabled = false;
    input.checkValidity();
    input.disabled = disabled;
    return input.id;
  }));
  expect(fields).toEqual([
    "vault-passphrase", "recover-passphrase", "recover-passphrase-again", "backup-passphrase", "restore-passphrase", "recovery-passphrase",
    "recover-file-passphrase", "recover-file-passphrase-again", "current-passphrase", "changed-passphrase", "confirm-passphrase",
    "rotate-passphrase", "export-passphrase", "import-vault-passphrase", "new-vault-passphrase"
  ]);
  for (const id of fields) await expect(manager.locator(`#${id}`)).toHaveAccessibleDescription("Enter the passphrase.");
  await manager.locator("#vault-action").click();
  await expect(manager.locator("#vault-status")).toHaveText("Vault locked");
  await manager.locator("#vault-passphrase").fill(PASSPHRASE);
  await manager.locator("#vault-action").click();
  await expect(manager.locator("#vault-status")).toHaveText("Vault unlocked");
  await expect(manager.locator(".field-problem")).toHaveCount(0);
});
