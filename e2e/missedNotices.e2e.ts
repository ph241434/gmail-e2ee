// Windows tell each other about a lock, a new key or a changed contact. These are the cases where
// that notice never arrives, or the window that should have sent it is gone.
import type { Page } from "@playwright/test";
import * as openpgp from "openpgp";
import {
  addContact, countWork, createIdentity, expect, letGo, openMail, openMessageTools, openSetting, PASSPHRASE, test, viewerFrame, type User
} from "./fixtures";

const ME = "pavel@example.test";
const ALICE = { name: "Alice", email: "alice@example.test" };
const TEXT = "only from a verified contact";

type Held = Window & { held?: boolean; letGo?: () => void };
type Area = { set(items: object): Promise<void>; remove(key: string): Promise<void> };

/** From here on, this window's writes to the shared state that hold `key` are lost. */
async function loseNotices(page: Page, key: string): Promise<void> {
  await page.evaluate((lost) => {
    const area = chrome.storage.session as unknown as Area;
    const set = area.set.bind(area);
    area.set = async (items) => { if (!(lost in items)) await set(items); };
  }, key);
}

/** An email from Alice, a verified contact, opened in the reader. */
async function openMailFromAlice({ context, extensionId }: User): Promise<{ manager: Page; mail: Page; armored: string }> {
  const manager = await createIdentity(context, extensionId, "First", ME);
  const own = await openpgp.readKey({ armoredKey: await manager.locator("#recipient-public-key").inputValue() });
  const { privateKey } = await openpgp.generateKey({ userIDs: [ALICE], type: "ecc", curve: "curve25519Legacy", format: "object" });
  await addContact(manager, privateKey.toPublic().armor(), { verify: true });
  const armored = await openpgp.encrypt({
    message: await openpgp.createMessage({ text: TEXT }), encryptionKeys: own, signingKeys: privateKey, config: { aeadProtect: false }
  });
  const mail = await openMail(context, ME);
  await mail.evaluate(([sender, text]) => {
    (window as unknown as { showMessage: (message: object) => void }).showMessage({ sender, text });
  }, [ALICE.email, armored]);
  await expect(viewerFrame(mail).locator("#viewer-text")).toHaveText(TEXT);
  return { manager, mail, armored };
}

async function withdraw(manager: Page): Promise<void> {
  await manager.locator("#verify-recipient-key").click();
  await expect(manager.locator("#operation-status")).toHaveText("Contact verification cleared.");
}

async function expectHidden(mail: Page): Promise<void> {
  const reader = viewerFrame(mail);
  await expect(reader.locator("#viewer-status")).toContainText("a key you have not verified", { timeout: 40_000 });
  await expect(reader.locator("#viewer-text")).toHaveText("");
}

test("an open email is hidden within half a minute if the notice of a withdrawn verification is lost", async ({ user }) => {
  const { manager, mail } = await openMailFromAlice(user);
  await loseNotices(manager, "contactsChanged");
  await withdraw(manager);
  await manager.close();
  await expectHidden(mail);
});

test("an email is not shown if the verification was withdrawn while it was being decrypted", async ({ user }) => {
  const { manager, mail, armored } = await openMailFromAlice(user);
  const reader = viewerFrame(mail);
  await reader.locator("body").evaluate(countWork);
  await reader.locator("body").evaluate(() => {
    const page = window as Held;
    const gate = new Promise<void>((done) => { page.letGo = done; });
    // The record of verified messages is used last, once the text has been decrypted.
    const transaction = IDBDatabase.prototype.transaction;
    const hold = Object.getOwnPropertyDescriptor(IDBTransaction.prototype, "oncomplete")!;
    IDBDatabase.prototype.transaction = function (...args) {
      const started = transaction.apply(this, args);
      if (!page.held && [args[0]].flat().includes("verified-messages")) {
        Object.defineProperty(started, "oncomplete", {
          set: (done: (event: Event) => void) => hold.set!.call(started, (event: Event) => {
            page.held = true;
            void gate.then(() => done(event));
          })
        });
      }
      return started;
    };
  });
  // The page asks for the same message again.
  await mail.evaluate(([claimedSender, armored]) => {
    const iframe = document.querySelector<HTMLIFrameElement>('[data-gmail-e2ee="viewer"] iframe')!;
    iframe.contentWindow!.postMessage({ type: "gmail-e2ee:show", frameId: iframe.src.split("#")[1], armored, claimedSender }, "*");
  }, [ALICE.email, armored]);
  await expect.poll(() => reader.locator("body").evaluate(() => (window as Held).held)).toBe(true);
  await loseNotices(manager, "contactsChanged");
  await withdraw(manager);
  await letGo(reader);
  await expect(reader.locator("#viewer-text")).toHaveText("");
  await expect(reader.locator("#viewer-status")).toContainText("a key you have not verified");
});

test("a key manager that missed a rotation stops using the key that was replaced", async ({ context, extensionId }) => {
  const manager = await createIdentity(context, extensionId, "First", ME);
  const other = await context.newPage();
  await other.goto(manager.url());
  await expect(other.locator("#vault-status")).toHaveText("Vault unlocked");
  await openMessageTools(manager);
  await manager.locator("#plaintext").fill("from before the rotation");
  await manager.locator("#encrypt").click();
  await expect(manager.locator("#encrypted-package")).toHaveValue(/BEGIN PGP MESSAGE/);

  // The plain web page never hears of it. Here the notice is lost instead.
  await loseNotices(other, "unlockedIdentity");
  await openSetting(other, "rotate-passphrase");
  await other.locator("#rotate-passphrase").fill(PASSPHRASE);
  await other.locator("#rotate-key").click();
  await other.locator("#confirm-vault-action").click();
  await expect(other.locator("#operation-status")).toContainText("Key rotated");
  const rotated = (await other.locator("#identity-fingerprint").textContent())!;
  await expect(manager.locator("#vault-status")).toHaveText("Vault unlocked");

  await manager.locator("#decrypt").click();
  await expect(manager.locator("#operation-status")).toContainText("locked or changed in another window");
  await expect(manager.locator("#vault-status")).toHaveText("Vault locked");
  await expect(manager.locator("#decrypted-message")).not.toContainText("from before the rotation");
  await manager.locator("#vault-passphrase").fill(PASSPHRASE);
  await manager.locator("#vault-action").click();
  await expect(manager.locator("#identity-fingerprint")).toHaveText(rotated);
});

test("every window locks even if the one that changed the passphrase closes right after saving", async ({ context, extensionId }) => {
  const manager = await createIdentity(context, extensionId, "First", ME);
  const popup = await context.newPage();
  await popup.goto(`chrome-extension://${extensionId}/popup.html`);
  await expect(popup.locator("#lock-status")).toHaveText("Unlocked");
  const savedVault = () => popup.evaluate(() => new Promise<string>((resolve) => {
    const open = indexedDB.open("gmail-e2ee-openpgp");
    open.onsuccess = () => {
      const get = open.result.transaction("identity-vault").objectStore("identity-vault").get("default");
      get.onsuccess = () => { open.result.close(); resolve(JSON.stringify(get.result)); };
    };
  }));
  const before = await savedVault();
  // Nothing this window asks for after saving is carried out, as if it had closed in that instant.
  await manager.evaluate(() => {
    const area = chrome.storage.session as unknown as Area;
    area.set = area.remove = () => new Promise<void>(() => undefined);
  });
  await openSetting(manager, "current-passphrase");
  await manager.locator("#current-passphrase").fill(PASSPHRASE);
  await manager.locator("#changed-passphrase").fill("a completely different one");
  await manager.locator("#confirm-passphrase").fill("a completely different one");
  await manager.locator("#change-passphrase").click();
  await expect.poll(savedVault).not.toBe(before);
  await expect(popup.locator("#lock-status")).toHaveText("Unlocked");

  await manager.close();
  await expect(popup.locator("#lock-status")).toHaveText("Locked");
  await popup.locator("#unlock-passphrase").fill("a completely different one");
  await popup.locator("#unlock").click();
  await expect(popup.locator("#lock-status")).toHaveText("Unlocked");
});
