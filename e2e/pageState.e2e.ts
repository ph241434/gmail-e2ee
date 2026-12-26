import {
  composeEncrypted, composeFrame, createIdentity, expect, openMail, test, viewerFrame
} from "./fixtures";

const ME = "pavel@example.test";

test("addresses with an apostrophe are suggested in full, and an unreadable one leaves the list empty", async ({ context, extensionId }) => {
  await createIdentity(context, extensionId, "Pavel Test", ME);
  for (const { to, cc, expected } of [
    { to: "o'brien@example.test", cc: "d'arcy@example.test", expected: "d'arcy@example.test, o'brien@example.test" },
    { to: "'anna@example.test'", cc: "", expected: "anna@example.test" },
    { to: "anna@example.test", cc: "o(x)brien@example.test", expected: "" },
    { to: "anna@example.test", cc: "\"o:brien\"@example.test", expected: "" }
  ]) {
    const mail = await openMail(context, ME, [to], cc);
    await mail.getByRole("button", { name: "Encrypt with Gmail E2EE" }).click();
    const frame = composeFrame(mail);
    await expect(frame.locator("#compose-form")).toBeVisible();
    // Gives a suggestion time to arrive, so an empty list is final.
    await mail.waitForTimeout(200);
    await expect(frame.locator("#compose-recipients")).toHaveValue(expected);
    await mail.close();
  }
});

test("the popup says so when locking fails", async ({ context, extensionId }) => {
  await createIdentity(context, extensionId, "Pavel Test", ME);
  const popup = await context.newPage();
  await popup.goto(`chrome-extension://${extensionId}/popup.html`);
  await expect(popup.locator("#lock-status")).toHaveText("Unlocked");
  await popup.evaluate(() => {
    const fail = async () => { throw new Error("storage failed"); };
    Object.defineProperties(chrome.storage.session, { set: { value: fail }, remove: { value: fail } });
  });
  await popup.locator("#lock").click();
  await expect(popup.locator("#popup-message")).toContainText("Locking failed");
  await expect(popup.locator("#lock-status")).toHaveText("Unlocked");
});

test("the popup does not offer to set up an identity when the saved one cannot be read", async ({ context, extensionId }) => {
  const manager = await createIdentity(context, extensionId, "Pavel Test", ME);
  await manager.locator("#vault-action").click();
  await expect(manager.locator("#vault-status")).toHaveText("Vault locked");
  const popup = await context.newPage();
  await popup.addInitScript(() => { IDBFactory.prototype.open = () => { throw new Error("storage failed"); }; });
  await popup.goto(`chrome-extension://${extensionId}/popup.html`);
  await expect(popup.locator("#lock-status")).toHaveText("Storage unavailable");
  await expect(popup.locator("#popup-message")).not.toBeEmpty();
  await expect(popup.locator("#open-key-manager")).toHaveText("Open key manager");
});

test("an open message is hidden at the next check even without the notice of a lock", async ({ context, extensionId }) => {
  const manager = await createIdentity(context, extensionId, "Pavel Test", ME);
  await context.addInitScript(() => {
    if (location.pathname !== "/viewer.html") return;
    const { onChanged } = chrome.storage;
    const add = onChanged.addListener.bind(onChanged);
    onChanged.addListener = (listener) => add((...change) => { if (!("noNotices" in window)) listener(...change); });
  });
  const mail = await openMail(context, ME, [ME]);
  await composeEncrypted(mail, "Already sent");
  await mail.locator("#send").click();
  const viewer = viewerFrame(mail);
  await expect(viewer.locator("#viewer-text")).toHaveText("Already sent");
  await viewer.locator("body").evaluate(() => { Object.assign(window, { noNotices: true }); });
  await manager.locator("#vault-action").click();
  await expect(manager.locator("#vault-status")).toHaveText("Vault locked");
  await viewer.locator("body").evaluate(() => { document.dispatchEvent(new Event("visibilitychange")); });
  await expect(viewer.locator("#viewer-text")).toHaveText("");
  await expect(viewer.locator("#viewer-status")).toContainText("Unlock Gmail E2EE");
});
