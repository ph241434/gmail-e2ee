import { test as base, chromium, type BrowserContext, type FrameLocator, type Page, type Worker } from "@playwright/test";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

/** The browser-test build: the real extension plus permission to run on the stand-in Gmail page. */
export const EXTENSION_PATH = resolve(dirname(fileURLToPath(import.meta.url)), "..", "dist-extension-e2e");
export const FAKE_GMAIL = "http://localhost:4173/mail";
export const PASSPHRASE = "browser test passphrase";

/** One person: their own browser profile with the extension installed. */
export interface User {
  context: BrowserContext;
  background: Worker;
  extensionId: string;
}

async function launchUser(): Promise<User> {
  const context = await chromium.launchPersistentContext("", {
    // The bundled Chromium supports extensions in headless mode; branded Chrome does not load them from flags.
    channel: "chromium",
    args: [`--disable-extensions-except=${EXTENSION_PATH}`, `--load-extension=${EXTENSION_PATH}`]
  });
  const background = context.serviceWorkers()[0] ?? await context.waitForEvent("serviceworker");
  return { context, background, extensionId: new URL(background.url()).host };
}

interface ExtensionFixtures {
  user: User;
  /** A second person with a separate profile, for exchanging messages. */
  otherUser: User;
  context: BrowserContext;
  background: Worker;
  extensionId: string;
}

export const test = base.extend<ExtensionFixtures>({
  user: async ({}, use) => {
    const user = await launchUser();
    await use(user);
    await user.context.close();
  },
  otherUser: async ({}, use) => {
    const user = await launchUser();
    await use(user);
    await user.context.close();
  },
  context: async ({ user }, use) => use(user.context),
  background: async ({ user }, use) => use(user.background),
  extensionId: async ({ user }, use) => use(user.extensionId)
});

export const expect = test.expect;

/**
 * The key manager tab. Installing the extension opens one by itself, a moment after the
 * browser starts; opening a second one at the same time races it, and Chrome can take
 * over the second tab's navigation. So the extension's own tab is used once it appears.
 */
async function keyManagerPage(context: BrowserContext, extensionId: string): Promise<Page> {
  const url = `chrome-extension://${extensionId}/options.html`;
  const opened = () => context.pages().find((page) => page.url() === url);
  for (let waited = 0; !opened() && waited < 5_000; waited += 100) await new Promise((done) => setTimeout(done, 100));
  const page = opened();
  if (page) {
    await page.waitForLoadState();
    return page;
  }
  const fresh = await context.newPage();
  await fresh.goto(url);
  return fresh;
}

/** Returns to the key manager's first view, if another one is shown. */
export async function goHome(manager: Page): Promise<void> {
  if (!await manager.locator("#home-view").isVisible()) await manager.locator(".back:visible").click();
}

/** Shows the part of the key manager for writing and reading without Gmail. */
export async function openMessageTools(manager: Page): Promise<void> {
  if (await manager.locator("#tools-view").isVisible()) return;
  await goHome(manager);
  await manager.locator("#go-to-tools").click();
}

/** Opens the setting that holds a field or button, unless it is open already. */
export async function openSetting(manager: Page, id: string): Promise<void> {
  const target = manager.locator(`#${id}`);
  if (await target.isVisible()) return;
  if (!await manager.locator("#settings-view").isVisible()) {
    await goHome(manager);
    await manager.locator("#go-to-settings").click();
  }
  if (!await target.isVisible()) await manager.locator(`.setting:has(#${id}) > summary`).click();
  await expect(target).toBeVisible();
}

/** Opens a saved contact from the list, by name or address. */
export async function openContact(manager: Page, who: string): Promise<void> {
  await goHome(manager);
  await manager.locator("#contact-list button", { hasText: who }).click();
  await expect(manager.locator("#contact-view")).toBeVisible();
}

/** Opens an empty contact, ready for a public key. */
export async function startContact(manager: Page): Promise<void> {
  await goHome(manager);
  await manager.locator("#add-contact").click();
  await expect(manager.locator("#recipient-public-key")).toBeFocused();
}

/** Loads another public key for the contact that is shown. */
export async function importContactKey(manager: Page, armoredKey: string): Promise<void> {
  if (!await manager.locator("#recipient-public-key").isVisible()) await manager.locator("#recipient-key-details > summary").click();
  await manager.locator("#recipient-public-key").fill(armoredKey);
  await manager.locator("#import-recipient-key").click();
}

/** Opens the key manager and creates a saved identity, leaving it unlocked. */
export async function createIdentity(
  context: BrowserContext,
  extensionId: string,
  name: string,
  email: string
): Promise<Page> {
  const page = await keyManagerPage(context, extensionId);
  await page.locator("#identity-name").fill(name);
  await page.locator("#identity-email").fill(email);
  await page.locator("#vault-passphrase").fill(PASSPHRASE);
  await page.locator("#vault-action").click();
  await expect(page.locator("#vault-status")).toHaveText("Vault unlocked");
  return page;
}

/** The identity's own armored public key, as shown in the key manager after unlocking. */
export async function ownPublicKey(manager: Page): Promise<string> {
  const key = await manager.locator("#recipient-public-key").inputValue();
  expect(key).toContain("BEGIN PGP PUBLIC KEY BLOCK");
  return key;
}

/** Imports someone's public key in the key manager and saves them as a contact. */
export async function addContact(manager: Page, armoredKey: string, options: { verify: boolean }): Promise<void> {
  await startContact(manager);
  await importContactKey(manager, armoredKey);
  await expect(manager.locator("#operation-status")).toContainText("imported");
  await manager.locator("#recipient-save-contact").click();
  await expect(manager.locator("#operation-status")).toContainText("Contact saved");
  if (options.verify) {
    // The app saves the decision before showing it, so the box is ticked a moment after the click.
    await manager.locator("#verify-recipient-key").click();
    await expect(manager.locator("#recipient-trust-status")).toHaveText("Verified contact");
  }
}

/** Opens the stand-in Gmail page as `from`, with `to` already in the compose window's To field. */
export async function openMail(context: BrowserContext, from: string, to: string[] = [], cc = ""): Promise<Page> {
  const page = await context.newPage();
  await page.goto(`${FAKE_GMAIL}?from=${encodeURIComponent(from)}&to=${encodeURIComponent(to.join(","))}&cc=${encodeURIComponent(cc)}`);
  return page;
}

export function viewerFrame(page: Page, index = 0): FrameLocator {
  return page.locator('[data-gmail-e2ee="viewer"] iframe').nth(index).contentFrame();
}

export function composeFrame(page: Page): FrameLocator {
  return page.locator('[data-gmail-e2ee="compose"] iframe').contentFrame();
}

/**
 * Types into a compose panel once it is on screen at its real size. Chromium can drop text
 * sent to a brand-new frame before that, a few milliseconds after it loads, which no person
 * could do. Checked at once, so a panel that loses text is reported as exactly that.
 */
export async function writeMessage(frame: FrameLocator, text: string): Promise<void> {
  await expect(frame.locator("#compose-text")).toBeVisible();
  await expect.poll(() => frame.locator("body").evaluate(() => window.innerHeight)).toBeGreaterThanOrEqual(140);
  await frame.locator("#compose-text").fill(text);
  expect(await frame.locator("#compose-text").inputValue()).toBe(text);
}

/** Writes a message in the compose frame and returns the armored text placed in the page's compose box. */
export async function composeEncrypted(page: Page, text: string): Promise<string> {
  await page.getByRole("button", { name: "Encrypt with Gmail E2EE" }).click();
  const frame = composeFrame(page);
  await writeMessage(frame, text);
  await frame.locator("#compose-encrypt").click();
  await expect(page.locator("#body")).toContainText("-----END PGP MESSAGE-----");
  return (await page.locator("#body").innerText()).trim();
}

type Held = Window & { working?: number; letGo?: () => void };

/**
 * Counts what the page has asked of the browser and not got back yet: cryptography, saved
 * data, the shared lock state, and turns. Runs inside the page, before anything is held.
 */
export function countWork(): void {
  const page = window as Held;
  if (page.working !== undefined) return;
  page.working = 0;
  const begin = () => { page.working! += 1; };
  const end = () => { page.working! -= 1; };
  const count = (owner: object, names: string[]) => {
    const methods = owner as Record<string, (...args: unknown[]) => Promise<unknown>>;
    for (const name of names) {
      const original = methods[name];
      methods[name] = async function (...args) {
        begin();
        try {
          return await original.apply(this, args);
        } finally {
          end();
        }
      };
    }
  };
  count(SubtleCrypto.prototype, [
    "importKey", "exportKey", "deriveKey", "deriveBits", "digest", "sign", "verify", "encrypt", "decrypt", "wrapKey", "unwrapKey"
  ]);
  count(chrome.storage.session, ["get", "set", "remove"]);
  count(LockManager.prototype, ["request"]);
  const open = IDBFactory.prototype.open;
  IDBFactory.prototype.open = function (...args) {
    const request = open.apply(this, args);
    begin();
    for (const outcome of ["success", "error"]) request.addEventListener(outcome, end);
    return request;
  };
  const transaction = IDBDatabase.prototype.transaction;
  IDBDatabase.prototype.transaction = function (...args) {
    const started = transaction.apply(this, args);
    begin();
    for (const outcome of ["complete", "abort"]) started.addEventListener(outcome, end);
    return started;
  };
}

/**
 * Lets a held step carry on, and returns once everything it set off is finished, however
 * long that takes. Only then does an unchanged page prove that the step did no damage. If
 * the damage is that the panel closes, this fails, and the test with it.
 */
export async function letGo(view: Page | FrameLocator): Promise<void> {
  const body = view.locator("body");
  const inFrame = await body.evaluate(async () => {
    const page = window as Held;
    if (page.working === undefined) throw new Error("countWork has to run before a step is held.");
    page.letGo!();
    // The page's own code runs to its end before a timer does, so a step that goes on has asked
    // for the next thing by then. Looked at a few times, in case it had to wait for its turn.
    for (let idle = 0; idle < 5; idle = page.working ? 0 : idle + 1) await new Promise((done) => setTimeout(done, 20));
    if (parent === window) return false;
    parent.postMessage({ type: "test:finished" }, "*");
    return true;
  });
  // Messages arrive in order, so by now the page around the panel has handled anything sent before.
  if (inFrame) {
    await expect.poll(() => body.page().evaluate(() =>
      (window as unknown as { pageSaw: { messages: string[] } }).pageSaw.messages.some((message) => message.includes("test:finished")))).toBe(true);
  }
}

/** Everything the page itself could observe: window messages and what appeared in its compose box. */
export async function everythingThePageSaw(page: Page): Promise<string> {
  return page.evaluate(() => JSON.stringify((window as unknown as { pageSaw: unknown }).pageSaw) + document.body.innerText);
}
