// Timing regressions: something is locked, replaced or changed while another step is still running.
// Each test holds one step at a known point, so none of them depends on how fast the computer is.
import type { FrameLocator, Page } from "@playwright/test";
import { composeEncrypted, composeFrame, createIdentity, expect, openMail, PASSPHRASE, test, viewerFrame } from "./fixtures";

const ME = "pavel@example.test";

type Held = Window & { held?: boolean; letGo?: () => void; seen?: string[] };

/** Makes the next lock check read "unlocked", then wait until `letGo` is called before it carries on. */
async function holdNextLockCheck(view: Page | FrameLocator): Promise<void> {
  await view.locator("body").evaluate(async () => {
    const page = window as Held;
    const area = chrome.storage.session as unknown as {
      get(key: string): Promise<Record<string, { unlockedAt: number }>>;
      set(items: object): Promise<void>;
    };
    const get = area.get.bind(area);
    const { unlockedIdentity } = await get("unlockedIdentity");
    const gate = new Promise<void>((done) => { page.letGo = done; });
    let first = true;
    area.get = async (key) => {
      const answer = get(key);
      if (first) {
        first = false;
        await answer;
        page.held = true;
        await gate;
      }
      return answer;
    };
    // Saving the same unlock again makes every page check the lock.
    await area.set({ unlockedIdentity: { ...unlockedIdentity, unlockedAt: unlockedIdentity.unlockedAt + 1 } });
  });
  await expect.poll(() => view.locator("body").evaluate(() => (window as Held).held)).toBe(true);
}

/** Makes the page's next WebCrypto call wait until `letGo` is called. */
async function holdNextCrypto(page: Page): Promise<void> {
  await page.evaluate(() => {
    const held = window as Held;
    held.held = false;
    const gate = new Promise<void>((done) => { held.letGo = done; });
    const methods = SubtleCrypto.prototype as unknown as Record<string, (...args: unknown[]) => Promise<unknown>>;
    for (const name of ["importKey", "deriveKey", "deriveBits", "digest", "sign", "verify", "encrypt", "decrypt"]) {
      const original = methods[name];
      methods[name] = async function (...args) {
        held.held = true;
        await gate;
        return original.apply(this, args);
      };
    }
  });
}

const isHeld = (page: Page) => expect.poll(() => page.evaluate(() => (window as Held).held)).toBe(true);
const letGo = (view: Page | FrameLocator) => view.locator("body").evaluate(async () => {
  (window as Held).letGo!();
  // Long enough for the outdated step to finish and do its damage, if it still can.
  await new Promise((done) => setTimeout(done, 1_500));
});

async function openPopup(manager: Page, extensionId: string): Promise<Page> {
  const popup = await manager.context().newPage();
  await popup.goto(`chrome-extension://${extensionId}/popup.html`);
  return popup;
}

/** Replaces the saved identity with a new one called Second. */
async function replaceIdentity(manager: Page): Promise<string> {
  const before = await manager.locator("#identity-fingerprint").textContent();
  await manager.locator("#advanced-key-options > summary").click();
  await manager.locator("#replace-name").fill("Second");
  await manager.locator("#replace-email").fill("second@example.test");
  await manager.locator("#new-vault-passphrase").fill(PASSPHRASE);
  await manager.locator("#replace-vault").click();
  await manager.locator("#confirm-vault-action").click();
  await expect(manager.locator("#identity-user-id")).toContainText("Second");
  const after = await manager.locator("#identity-fingerprint").textContent();
  expect(after).not.toBe(before);
  return after!;
}

test("an outdated lock check cannot unlock the compose panel, popup or key manager again", async ({ context, extensionId }) => {
  const manager = await createIdentity(context, extensionId, "First", ME);
  const popup = await openPopup(manager, extensionId);
  await expect(popup.locator("#lock-status")).toHaveText("Unlocked");
  const mail = await openMail(context, ME, [ME]);
  await mail.getByRole("button", { name: "Encrypt with Gmail E2EE" }).click();
  const compose = composeFrame(mail);
  await expect(compose.locator("#compose-encrypt")).toBeVisible();

  await holdNextLockCheck(compose);
  await holdNextLockCheck(popup);
  await holdNextLockCheck(manager);
  await manager.evaluate(() => chrome.storage.session.remove("unlockedIdentity"));
  await expect(compose.locator("#compose-unlock")).toBeVisible();
  await expect(popup.locator("#lock-status")).toHaveText("Locked");
  await expect(manager.locator("#vault-status")).toHaveText("Vault locked");

  await Promise.all([letGo(compose), letGo(popup), letGo(manager)]);
  await expect.soft(compose.locator("#compose-encrypt")).toBeHidden();
  await expect.soft(popup.locator("#lock-status")).toHaveText("Locked");
  expect.soft(await manager.locator("#vault-status").textContent()).toBe("Vault locked");
});

test("an outdated lock check cannot show a decrypted email again", async ({ context, extensionId }) => {
  const manager = await createIdentity(context, extensionId, "First", ME);
  const mail = await openMail(context, ME, [ME]);
  const armored = await composeEncrypted(mail, "only while unlocked");
  await mail.evaluate((text) => {
    const message = document.createElement("div");
    message.style.whiteSpace = "pre-wrap";
    message.textContent = text;
    document.body.append(message);
  }, armored);
  const viewer = viewerFrame(mail);
  await expect(viewer.locator("body")).toContainText("only while unlocked");

  await holdNextLockCheck(viewer);
  await manager.evaluate(() => chrome.storage.session.remove("unlockedIdentity"));
  await expect(viewer.locator("body")).not.toContainText("only while unlocked");
  await letGo(viewer);
  expect(await viewer.locator("body").textContent()).not.toContain("only while unlocked");
});

for (const place of ["popup", "key manager"] as const) {
  test(`unlocking in the ${place} while another window replaces the identity does not bring the old one back`, async ({ context, extensionId }) => {
    const manager = await createIdentity(context, extensionId, "First", ME);
    const other = place === "popup" ? await openPopup(manager, extensionId) : await context.newPage();
    if (place === "key manager") await other.goto(`chrome-extension://${extensionId}/options.html`);
    const [field, button, status] = place === "popup"
      ? ["#unlock-passphrase", "#unlock", "#popup-message"]
      : ["#vault-passphrase", "#vault-action", "#operation-status"];
    await expect(other.locator(place === "popup" ? "#lock-status" : "#vault-status")).toContainText(/unlocked/i);
    await manager.locator("#vault-action").click();
    await expect(other.locator(place === "popup" ? "#lock-status" : "#vault-status")).toHaveText(/^(Vault l|L)ocked$/);

    // Every message shown is recorded, because a later one can replace it.
    await other.evaluate((selector) => {
      const page = window as Held;
      const shown = document.querySelector(selector)!;
      page.seen = [];
      new MutationObserver(() => page.seen!.push(shown.textContent!)).observe(shown, { childList: true, characterData: true, subtree: true });
    }, status);
    await holdNextCrypto(other);
    await other.locator(field).fill(PASSPHRASE);
    await other.locator(button).click();
    await isHeld(other);
    const second = await replaceIdentity(manager);
    await letGo(other);

    await expect.poll(() => other.evaluate(() => (window as Held).seen!.join("\n"))).toContain("changed in another window");
    await expect(other.locator("#identity-fingerprint")).toHaveText(second);
    await expect(manager.locator("#identity-fingerprint")).toHaveText(second);
    await expect(manager.locator("#identity-user-id")).toContainText("Second");
  });
}

test("locking from another window discards what the key manager was encrypting or decrypting", async ({ context, extensionId }) => {
  const manager = await createIdentity(context, extensionId, "First", ME);
  await manager.locator("#plaintext").fill("discard me");
  await manager.locator("#encrypt").click();
  await expect(manager.locator("#encrypted-package")).toHaveValue(/BEGIN PGP MESSAGE/);
  const armored = await manager.locator("#encrypted-package").inputValue();
  const popup = await openPopup(manager, extensionId);

  for (const action of ["encrypt", "decrypt"] as const) {
    await manager.reload();
    await expect(manager.locator("#vault-status")).toHaveText("Vault unlocked");
    await manager.locator("#plaintext").fill("discard me");
    if (action === "decrypt") {
      await manager.locator("details:has(#encrypted-package) > summary").click();
      await manager.locator("#encrypted-package").fill(armored);
    }
    await manager.evaluate(() => {
      const page = window as Held;
      page.seen = [];
      const status = document.querySelector("#operation-status")!;
      const output = document.querySelector("#decrypted-message")!;
      for (const shown of [status, output]) {
        new MutationObserver(() => page.seen!.push(shown.textContent!)).observe(shown, { childList: true, characterData: true, subtree: true });
      }
      chrome.storage.onChanged.addListener(() => page.seen!.push("lock noticed"));
    });
    await holdNextCrypto(manager);
    await manager.locator(`#${action}`).click();
    await isHeld(manager);
    await popup.locator("#lock").click();
    const seen = () => manager.evaluate(() => (window as Held).seen!.join("\n"));
    await expect.poll(seen).toContain("lock noticed");
    await letGo(manager);

    await expect.poll(seen).toContain("so the result was discarded");
    expect(await seen()).not.toMatch(/Signed and encrypted|discard me/);
    await expect(manager.locator("#vault-status")).toHaveText("Vault locked");
    await popup.locator("#unlock-passphrase").fill(PASSPHRASE);
    await popup.locator("#unlock").click();
    await expect(popup.locator("#lock-status")).toHaveText("Unlocked");
  }
});

test("message boxes never use the browser's spell checker or writing help", async ({ context, extensionId }) => {
  const manager = await createIdentity(context, extensionId, "First", ME);
  const mail = await openMail(context, ME, [ME]);
  await mail.getByRole("button", { name: "Encrypt with Gmail E2EE" }).click();
  for (const box of [manager.locator("#plaintext"), composeFrame(mail).locator("#compose-text")]) {
    expect(await box.evaluate((input: HTMLTextAreaElement) => input.spellcheck)).toBe(false);
    await expect(box).toHaveAttribute("writingsuggestions", "false");
  }
});
