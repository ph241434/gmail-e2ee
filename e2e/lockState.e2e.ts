import type { Page, Worker } from "@playwright/test";
import {
  composeEncrypted, composeFrame, createIdentity, expect, openMail, PASSPHRASE, test, viewerFrame, writeMessage
} from "./fixtures";

const AUTO_LOCK_MINUTES = 60;
const AUTO_LOCK_ALARM = "gmail-e2ee-auto-lock";

/** Whether the unlocked identity is still stored, whatever a page shows at the moment. */
const isUnlocked = (background: Worker) => background.evaluate(async () => {
  const area = chrome.storage.session as unknown as { get(key: string): Promise<object> };
  return "unlockedIdentity" in await area.get("unlockedIdentity");
});

test("the key manager opens on install and creates an identity", async ({ context, extensionId }) => {
  // Installing the extension opens the key manager by itself.
  await expect.poll(() => context.pages().some((page) => page.url().endsWith("/options.html"))).toBe(true);
  const page = await createIdentity(context, extensionId, "Pavel Test", "pavel@example.test");
  await expect(page.locator("#home-heading")).toHaveText("Pavel Test");
  await expect(page.locator("#identity-user-id")).toHaveText("pavel@example.test");
});

test("the popup and key manager lock and unlock together", async ({ context, extensionId, background }) => {
  const manager = await createIdentity(context, extensionId, "Pavel Test", "pavel@example.test");
  const fingerprint = await manager.locator("#identity-fingerprint").textContent();

  const popup = await context.newPage();
  await popup.goto(`chrome-extension://${extensionId}/popup.html`);
  await expect(popup.locator("#lock-status")).toHaveText("Unlocked");
  await expect(popup.locator("#identity-fingerprint")).toHaveText(fingerprint!);
  // Unlocking starts the auto-lock timer in the background worker.
  await expect.poll(() => background.evaluate((name) => chrome.alarms.get(name).then(Boolean), AUTO_LOCK_ALARM)).toBe(true);

  await popup.locator("#lock").click();
  await expect(popup.locator("#lock-status")).toHaveText("Locked");
  await expect(manager.locator("#vault-status")).toHaveText("Vault locked");
  await expect(manager.locator("#operation-status")).toHaveText("Locked from another window.");
  await expect.poll(() => background.evaluate((name) => chrome.alarms.get(name).then(Boolean), AUTO_LOCK_ALARM)).toBe(false);

  await popup.locator("#unlock-passphrase").fill("definitely the wrong passphrase");
  await popup.locator("#unlock").click();
  await expect(popup.locator("#popup-message")).toContainText("Unable to unlock");
  await expect(popup.locator("#lock-status")).toHaveText("Locked");

  await popup.locator("#unlock-passphrase").fill(PASSPHRASE);
  await popup.locator("#unlock").click();
  await expect(popup.locator("#lock-status")).toHaveText("Unlocked");
  await expect(popup.locator("#unlock-passphrase")).toHaveValue("");
  await expect(manager.locator("#vault-status")).toHaveText("Vault unlocked");
  await expect(manager.locator("#identity-fingerprint")).toHaveText(fingerprint!);
});

test("the auto-lock alarm locks every page", async ({ context, extensionId, background }) => {
  const me = "pavel@example.test";
  const manager = await createIdentity(context, extensionId, "Pavel Test", me);
  // One mail page with a decrypted message open and another one being written.
  const mail = await openMail(context, me, [me]);
  await composeEncrypted(mail, "Already sent");
  await mail.locator("#send").click();
  const viewer = viewerFrame(mail);
  await expect(viewer.locator("#viewer-text")).toHaveText("Already sent");
  await mail.getByRole("button", { name: "Encrypt with Gmail E2EE" }).click();
  const compose = composeFrame(mail);
  await writeMessage(compose, "Still a draft");
  const popup = await context.newPage();
  await popup.goto(`chrome-extension://${extensionId}/popup.html`);
  await expect(popup.locator("#lock-status")).toHaveText("Unlocked");

  // Fire the timer now rather than waiting an hour.
  await background.evaluate((name) => chrome.alarms.create(name, { when: Date.now() }), AUTO_LOCK_ALARM);
  await expect(manager.locator("#vault-status")).toHaveText("Vault locked");
  await expect(popup.locator("#lock-status")).toHaveText("Locked");
  await expect(popup.locator("#identity-summary")).toBeHidden();
  await expect(viewer.locator("#viewer-status")).toHaveText("Encrypted message. Unlock Gmail E2EE to read it.");
  await expect(viewer.locator("#viewer-text")).toHaveText("");
  await expect(compose.locator("#compose-status")).toHaveText("Unlock Gmail E2EE to write an encrypted message.");
  await expect(compose.locator("#compose-text")).toBeHidden();
});

// The alarm can be late, so an open page also applies the time limit itself. Only the popup's
// clock is moved here, and it stands still otherwise, so nothing else can be what locks.
for (const { when, trigger } of [
  { when: "at its next regular check", trigger: (popup: Page) => popup.clock.runFor(30_000) },
  {
    when: "as soon as it is shown again",
    trigger: (popup: Page) => popup.evaluate(() => { document.dispatchEvent(new Event("visibilitychange")); })
  }
]) {
  test(`an open page locks every page ${when} once the time limit has passed`, async ({ context, extensionId, background }) => {
    const manager = await createIdentity(context, extensionId, "Pavel Test", "pavel@example.test");
    const popup = await context.newPage();
    const now = Date.now();
    await popup.clock.install({ time: now });
    await popup.clock.pauseAt(now + 1_000);
    await popup.goto(`chrome-extension://${extensionId}/popup.html`);
    await expect(popup.locator("#lock-status")).toHaveText("Unlocked");

    // Moves the time without running any timer.
    await popup.clock.setSystemTime(now + AUTO_LOCK_MINUTES * 60_000 + 1_000);
    expect(await isUnlocked(background)).toBe(true);
    await trigger(popup);
    await expect.poll(() => isUnlocked(background)).toBe(false);
    await expect(popup.locator("#lock-status")).toHaveText("Locked");
    await expect(manager.locator("#vault-status")).toHaveText("Vault locked");
  });
}

test("a popup window that stays open never shows an outdated message", async ({ context, extensionId, background }) => {
  const manager = await createIdentity(context, extensionId, "Pavel Test", "pavel@example.test");
  // The Unlock button inside Gmail opens the popup as a window, which does not close by itself.
  const popup = await context.newPage();
  await popup.goto(`chrome-extension://${extensionId}/popup.html`);
  const message = popup.locator("#popup-message");
  const unlock = async (page: Page, passphrase = PASSPHRASE) => {
    const [field, button] = page === popup ? ["#unlock-passphrase", "#unlock"] : ["#vault-passphrase", "#vault-action"];
    await page.locator(field).fill(passphrase);
    await page.locator(button).click();
  };
  /** Both lines change together, so the message is read once, without waiting for it to go away. */
  const expectOnlyBadge = async (state: string) => {
    await expect(popup.locator("#lock-status")).toHaveText(state);
    expect(await message.textContent()).toBe("");
  };

  await popup.locator("#lock").click();
  await expect(message).toHaveText("Locked.");
  await unlock(manager);
  await expectOnlyBadge("Unlocked");

  await popup.locator("#lock").click();
  await unlock(popup);
  await expect(message).toHaveText("Unlocked.");
  await manager.locator("#vault-action").click();
  await expectOnlyBadge("Locked");

  await unlock(popup);
  await expect(message).toHaveText("Unlocked.");
  await background.evaluate((name) => chrome.alarms.create(name, { when: Date.now() }), AUTO_LOCK_ALARM);
  await expectOnlyBadge("Locked");

  await unlock(popup, "definitely the wrong passphrase");
  await expect(message).toContainText("Unable to unlock");
  await unlock(manager);
  await expectOnlyBadge("Unlocked");
});

test("a locked key manager stays locked after a reload, an unlocked one stays unlocked", async ({ context, extensionId }) => {
  const manager = await createIdentity(context, extensionId, "Pavel Test", "pavel@example.test");
  await manager.reload();
  await expect(manager.locator("#vault-status")).toHaveText("Vault unlocked");
  await manager.locator("#vault-action").click();
  await expect(manager.locator("#vault-status")).toHaveText("Vault locked");
  await manager.reload();
  await expect(manager.locator("#vault-status")).toHaveText("Vault locked");
});

test("Lock in the popup counts even if the popup closes in the same moment", async ({ context, extensionId, background }) => {
  await createIdentity(context, extensionId, "Pavel Test", "pavel@example.test");
  const popup = await context.newPage();
  await popup.goto(`chrome-extension://${extensionId}/popup.html`);
  await expect(popup.locator("#lock-status")).toHaveText("Unlocked");
  expect(await isUnlocked(background)).toBe(true);
  await popup.evaluate(() => {
    document.querySelector<HTMLButtonElement>("#lock")!.click();
    location.href = "about:blank";
  });
  await expect.poll(() => isUnlocked(background)).toBe(false);
});

test("Lock in the key manager survives a reload, even while another window is busy", async ({ context, extensionId, background }) => {
  const manager = await createIdentity(context, extensionId, "Pavel Test", "pavel@example.test");
  const other = await context.newPage();
  await other.goto(`chrome-extension://${extensionId}/popup.html`);
  // The other window is unlocking or checking the time limit, and takes long over it.
  await other.evaluate(() => new Promise<void>((started) => {
    void navigator.locks.request("gmail-e2ee-session", () => new Promise<void>(() => started()));
  }));
  await manager.locator("#vault-action").click();
  await expect(manager.locator("#vault-status")).toHaveText("Vault locked");
  await manager.reload();
  await expect.poll(() => isUnlocked(background)).toBe(false);
  await expect(manager.locator("#vault-status")).toHaveText("Vault locked");
  await expect(other.locator("#lock-status")).toHaveText("Locked");
});
