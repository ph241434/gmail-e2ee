// Browser regressions from the independent review of the Phase 5 changes. The numbers are that
// review's findings; those that need no browser are in tests/reviewRegressions.test.ts.
import type { FrameLocator, Page } from "@playwright/test";
import * as openpgp from "openpgp";
import {
  addContact, composeEncrypted, composeFrame, createIdentity, expect, openMail, ownPublicKey, PASSPHRASE, test, writeMessage
} from "./fixtures";

const ME = "pavel@example.test";
const ALICE = { name: "Alice", email: "alice@example.test" };
const BOB = { name: "Bob", email: "bob@example.test" };

type Held = Window & { held?: boolean; letGo?: () => void };
type View = Page | FrameLocator;

/** Lets the page's nth read of the lock state get its answer, then holds that answer back until `letGo`. */
async function holdSessionRead(view: View, nth: number): Promise<void> {
  await view.locator("body").evaluate((_body, wanted) => {
    const page = window as Held;
    const area = chrome.storage.session as unknown as { get(key: string): Promise<unknown> };
    const get = area.get.bind(area);
    const gate = new Promise<void>((done) => { page.letGo = done; });
    let reads = 0;
    page.held = false;
    area.get = async (key) => {
      const answer = await get(key);
      if (key === "unlockedIdentity" && ++reads === wanted) {
        page.held = true;
        await gate;
      }
      return answer;
    };
  }, nth);
}

/** Lets the panel's last read of the saved contacts finish, then holds its answer back until `letGo`. */
async function holdLastContactRead(view: View): Promise<void> {
  await view.locator("body").evaluate(() => {
    const page = window as Held;
    const area = chrome.storage.session as unknown as { get(key: string): Promise<unknown> };
    const get = area.get.bind(area);
    const gate = new Promise<void>((done) => { page.letGo = done; });
    let reads = 0;
    page.held = false;
    area.get = async (key) => {
      const answer = await get(key);
      // The second read of the lock state comes right before the last read of the contacts.
      if (key === "unlockedIdentity" && ++reads === 2) {
        Object.defineProperty(IDBTransaction.prototype, "oncomplete", {
          set(this: IDBTransaction, done: () => void) {
            this.addEventListener("complete", () => {
              page.held = true;
              void gate.then(done);
            });
          }
        });
      }
      return answer;
    };
  });
}

/** Makes the page's next WebCrypto call wait until `letGo`. */
async function holdNextCrypto(
  page: Page,
  names = ["importKey", "deriveKey", "deriveBits", "digest", "sign", "verify", "encrypt", "decrypt"]
): Promise<void> {
  await page.evaluate((names) => {
    const held = window as Held;
    held.held = false;
    const gate = new Promise<void>((done) => { held.letGo = done; });
    const methods = SubtleCrypto.prototype as unknown as Record<string, (...args: unknown[]) => Promise<unknown>>;
    for (const name of names) {
      const original = methods[name];
      methods[name] = async function (...args) {
        held.held = true;
        await gate;
        return original.apply(this, args);
      };
    }
  }, names);
}

const isHeld = (view: View) => expect.poll(() => view.locator("body").evaluate(() => (window as Held).held)).toBe(true);
async function letGo(view: View): Promise<void> {
  await view.locator("body").evaluate(() => (window as Held).letGo!());
  // Long enough for the outdated step to finish and do its damage, if it still can. Waited
  // for out here, because the damage can be that the panel itself closes.
  await new Promise((done) => setTimeout(done, 1_500));
}
const isUnlocked = (page: Page) => page.evaluate(async () =>
  "unlockedIdentity" in await (chrome.storage.session as unknown as { get(key: string): Promise<object> }).get("unlockedIdentity"));

async function openPopup(manager: Page, extensionId: string): Promise<Page> {
  const popup = await manager.context().newPage();
  await popup.goto(`chrome-extension://${extensionId}/popup.html`);
  return popup;
}

async function openManager(manager: Page): Promise<Page> {
  const other = await manager.context().newPage();
  await other.goto(manager.url());
  await expect(other.locator("#vault-status")).toHaveText("Vault unlocked");
  return other;
}

async function unlock(popup: Page): Promise<void> {
  await popup.locator("#unlock-passphrase").fill(PASSPHRASE);
  await popup.locator("#unlock").click();
}

async function newKey(...userIDs: (typeof ALICE)[]): Promise<openpgp.PrivateKey> {
  return (await openpgp.generateKey({ userIDs, type: "ecc", curve: "curve25519Legacy", format: "object" })).privateKey;
}
const armorOf = (key: openpgp.PrivateKey) => key.toPublic().armor();
const revokedCopy = async (key: openpgp.PrivateKey) => (await openpgp.revokeKey({ key, format: "armored" })).publicKey;

/** Encrypts to yourself in the key manager, then decrypts the result there. */
async function showDecrypted(manager: Page, text: string): Promise<void> {
  await manager.locator("#plaintext").fill(text);
  await manager.locator("#encrypt").click();
  await expect(manager.locator("#encrypted-package")).toHaveValue(/BEGIN PGP MESSAGE/);
  await manager.locator("#decrypt").click();
  await expect(manager.locator("#decrypted-message")).toHaveText(text);
}

test("1: a key manager that is still opening does not miss a lock", async ({ context, extensionId }) => {
  const manager = await createIdentity(context, extensionId, "First", ME);
  const late = await context.newPage();
  // The new window reads "unlocked", and gets to see that answer only after the lock.
  await late.addInitScript(() => {
    const page = window as Held;
    const area = chrome.storage.session as unknown as { get(key: string): Promise<unknown> };
    const get = area.get.bind(area);
    const gate = new Promise<void>((done) => { page.letGo = done; });
    area.get = async (key) => {
      const answer = await get(key);
      if (!page.held && key === "unlockedIdentity") {
        page.held = true;
        await gate;
      }
      return answer;
    };
  });
  await late.goto(manager.url());
  await isHeld(late);
  await manager.locator("#vault-action").click();
  await expect.poll(() => isUnlocked(manager)).toBe(false);
  await letGo(late);
  await expect(late.locator("#vault-status")).toHaveText("Vault locked");
  await expect(late.locator("#encrypt")).toBeDisabled();
});

test("1: a lock is followed even if the saved vault cannot be read", async ({ context, extensionId }) => {
  const manager = await createIdentity(context, extensionId, "First", ME);
  await showDecrypted(manager, "gone after the lock");
  const popup = await openPopup(manager, extensionId);
  await manager.evaluate(() => { IDBFactory.prototype.open = () => { throw new Error("Storage is broken."); }; });
  await popup.locator("#lock").click();
  await expect(manager.locator("#vault-status")).not.toHaveText("Vault unlocked");
  await expect(manager.locator("#decrypted-message")).not.toContainText("gone after the lock");
  await expect(manager.locator("#encrypt")).toBeDisabled();
});

test("1: a lock clears the key manager at once, even in the middle of an operation", async ({ context, extensionId }) => {
  const manager = await createIdentity(context, extensionId, "First", ME);
  await showDecrypted(manager, "gone after the lock");
  const popup = await openPopup(manager, extensionId);
  await holdNextCrypto(manager);
  await manager.locator("#decrypt").click();
  await isHeld(manager);
  await popup.locator("#lock").click();
  await expect(manager.locator("#vault-status")).toHaveText("Vault locked");
  await expect(manager.locator("#decrypted-message")).not.toContainText("gone after the lock");
  await letGo(manager);
  await expect(manager.locator("#vault-status")).toHaveText("Vault locked");
  await expect(manager.locator("#decrypted-message")).not.toContainText("gone after the lock");
  await expect(manager.locator("#encrypt")).toBeDisabled();
});

for (const place of ["popup", "key manager"] as const) {
  test(`2: an unlock in the ${place} that began before a newer lock does not undo it`, async ({ context, extensionId }) => {
    const manager = await createIdentity(context, extensionId, "First", ME);
    const slow = place === "popup" ? await openPopup(manager, extensionId) : await openManager(manager);
    const popup = await openPopup(manager, extensionId);
    await popup.locator("#lock").click();
    const [field, button, status] = place === "popup"
      ? ["#unlock-passphrase", "#unlock", "#lock-status"]
      : ["#vault-passphrase", "#vault-action", "#vault-status"];
    await expect(slow.locator(status)).toHaveText(/^(Vault l|L)ocked$/);

    await holdNextCrypto(slow);
    await slow.locator(field).fill(PASSPHRASE);
    await slow.locator(button).click();
    await isHeld(slow);
    await unlock(popup);
    await expect(popup.locator("#lock-status")).toHaveText("Unlocked");
    await popup.locator("#lock").click();
    await expect(popup.locator("#lock-status")).toHaveText("Locked");
    await letGo(slow);

    expect(await isUnlocked(popup)).toBe(false);
    await expect(slow.locator(status)).toHaveText(/^(Vault l|L)ocked$/);
  });
}

test("2: a rotation that finishes after a lock saves the new key but leaves it locked", async ({ context, extensionId }) => {
  const manager = await createIdentity(context, extensionId, "First", ME);
  const before = await manager.locator("#identity-fingerprint").textContent();
  const popup = await openPopup(manager, extensionId);
  await manager.locator("#advanced-key-options > summary").click();
  await manager.locator("#rotate-passphrase").fill(PASSPHRASE);
  await manager.locator("#rotate-key").click();
  await holdNextCrypto(manager);
  await manager.locator("#confirm-vault-action").click();
  await isHeld(manager);
  await popup.locator("#lock").click();
  await letGo(manager);

  await expect(manager.locator("#operation-status")).toContainText("saved");
  await expect(manager.locator("#operation-status")).toContainText("locked");
  await expect(manager.locator("#vault-status")).toHaveText("Vault locked");
  expect(await isUnlocked(popup)).toBe(false);
  await unlock(popup);
  await expect(popup.locator("#lock-status")).toHaveText("Unlocked");
  expect(await popup.locator("#identity-fingerprint").textContent()).not.toBe(before);
});

test("3: an older copy of a revoked key cannot be used as an unsaved key", async ({ context, extensionId }) => {
  const manager = await createIdentity(context, extensionId, "First", ME);
  const alice = await newKey(ALICE);
  await addContact(manager, armorOf(alice), { verify: true });
  await manager.locator("#recipient-public-key").fill(await revokedCopy(alice));
  await manager.locator("#import-recipient-key").click();
  await expect(manager.locator("#recipient-trust-status")).toHaveText("Key revoked");

  await manager.locator("#recipient-contact").selectOption({ label: "Unsaved key" });
  await expect(manager.locator("#operation-status")).toHaveText("Using an unsaved public key.");
  await manager.locator("#recipient-public-key").fill(armorOf(alice));
  await manager.locator("#import-recipient-key").click();
  await expect(manager.locator("#operation-status")).toContainText("revoked");
  await expect(manager.locator("#verify-recipient-key")).toBeDisabled();
  await expect(manager.locator("#encrypt")).toBeDisabled();
});

for (const [when, hold, noticeLost] of [
  ["just before the last check of the contacts, even if the notice of it is lost,", (frame: View) => holdSessionRead(frame, 2), true],
  ["during the last check of the contacts", holdLastContactRead, false]
] as const) {
  test(`5: a verification withdrawn ${when} still stops the message`, async ({ context, extensionId }) => {
    const manager = await createIdentity(context, extensionId, "First", ME);
    await addContact(manager, armorOf(await newKey(ALICE)), { verify: true });
    const mail = await openMail(context, ME, [ALICE.email]);
    await mail.getByRole("button", { name: "Encrypt with Gmail E2EE" }).click();
    const frame = composeFrame(mail);
    await writeMessage(frame, "not for an unverified key");
    await expect(frame.locator("#compose-recipients")).toHaveValue(ALICE.email);
    if (noticeLost) {
      await manager.evaluate(() => {
        const area = chrome.storage.session as unknown as { set(items: object): Promise<void> };
        const set = area.set.bind(area);
        area.set = async (items) => { if (!("contactsChanged" in items)) await set(items); };
      });
    }
    await hold(frame);
    await frame.locator("#compose-encrypt").click();
    await isHeld(frame);
    await manager.locator("#verify-recipient-key").click();
    // Not the "Unverified" label: that is shown at once, before the decision is saved.
    await expect(manager.locator("#operation-status")).toHaveText("Contact verification cleared.");
    await letGo(frame);
    await expect(frame.locator("#compose-problems")).toContainText("changed");
    expect(await mail.locator("#body").textContent()).not.toContain("BEGIN PGP MESSAGE");
    await expect(frame.locator("#compose-text")).toHaveValue("not for an unverified key");
  });
}

test("6: the page cannot add a recipient after the message was submitted", async ({ context, extensionId }) => {
  const manager = await createIdentity(context, extensionId, "First", ME);
  await addContact(manager, armorOf(await newKey(BOB)), { verify: true });
  const mail = await openMail(context, ME, [ME]);
  await mail.getByRole("button", { name: "Encrypt with Gmail E2EE" }).click();
  const frame = composeFrame(mail);
  await expect(frame.locator("#compose-recipients")).toHaveValue(ME);
  await frame.locator("#compose-recipients").fill("");
  await writeMessage(frame, "for nobody yet");
  await holdSessionRead(frame, 1);
  await frame.locator("#compose-encrypt").click();
  await mail.evaluate(async (email) => {
    const compose = document.querySelector<HTMLIFrameElement>('[data-gmail-e2ee="compose"] iframe')!;
    const frameId = new URL(compose.src).hash.slice(1);
    compose.contentWindow!.postMessage({ type: "gmail-e2ee:compose", frameId, recipients: [email] }, "*");
    await new Promise((done) => setTimeout(done, 300));
  }, BOB.email);
  await letGo(frame);
  await expect(frame.locator("#compose-problems")).toContainText("at least one recipient");
  await expect(frame.locator("#compose-recipients")).toHaveValue("");
  expect(await mail.locator("#body").textContent()).not.toContain("BEGIN PGP MESSAGE");
});

test("7: a lock during the last check keeps the message out of the email", async ({ context, extensionId }) => {
  const manager = await createIdentity(context, extensionId, "First", ME);
  const mail = await openMail(context, ME, [ME]);
  await mail.getByRole("button", { name: "Encrypt with Gmail E2EE" }).click();
  const frame = composeFrame(mail);
  await writeMessage(frame, "locked just in time");
  await expect(frame.locator("#compose-recipients")).toHaveValue(ME);
  await holdSessionRead(frame, 2);
  await frame.locator("#compose-encrypt").click();
  await isHeld(frame);
  await manager.locator("#vault-action").click();
  await expect(frame.locator("#compose-unlock")).toBeVisible();
  await letGo(frame);
  expect(await mail.locator("#body").textContent()).not.toContain("BEGIN PGP MESSAGE");
  await expect(frame.locator("#compose-text")).toHaveValue("locked just in time");
});

test("8: a different identity does not inherit the key manager's draft or recipients", async ({ context, extensionId }) => {
  const manager = await createIdentity(context, extensionId, "First", ME);
  const other = await openManager(manager);
  await manager.locator("#plaintext").fill("written by First");
  await manager.locator("#extra-recipients").fill(BOB.email);
  await other.locator("#advanced-key-options > summary").click();
  await other.locator("#replace-name").fill("Second");
  await other.locator("#replace-email").fill("second@example.test");
  await other.locator("#new-vault-passphrase").fill(PASSPHRASE);
  await other.locator("#replace-vault").click();
  await other.locator("#confirm-vault-action").click();
  await expect(manager.locator("#identity-user-id")).toContainText("Second");
  await expect(manager.locator("#plaintext")).toHaveValue("");
  await expect(manager.locator("#extra-recipients")).toHaveValue("");
});

test("8: every window shows the address of a reissued key", async ({ context, extensionId }) => {
  const manager = await createIdentity(context, extensionId, "First", ME);
  const key = await newKey(ALICE);
  const reissued = (await openpgp.reformatKey({ privateKey: key, userIDs: [BOB], format: "object" })).privateKey;
  const importKey = async (armored: string) => {
    await manager.locator("#backup-options").evaluate((details: HTMLDetailsElement) => { details.open = true; });
    await manager.locator("#import-key-text").fill(armored);
    await manager.locator("#import-vault-passphrase").fill(PASSPHRASE);
    await manager.locator("#import-key").click();
    await manager.locator("#confirm-vault-action").click();
    await expect(manager.locator("#operation-status")).toContainText("Key imported");
  };
  await importKey(key.armor());
  const other = await openManager(manager);
  await expect(other.locator("#identity-user-id")).toContainText(ALICE.email);
  await importKey(reissued.armor());
  await expect(other.locator("#identity-user-id")).toContainText(BOB.email);
});

test("9: a sender revoked during decryption is not shown as verified", async ({ context, extensionId }) => {
  const manager = await createIdentity(context, extensionId, "First", ME);
  const alice = await newKey(ALICE);
  const armored = await openpgp.encrypt({
    message: await openpgp.createMessage({ text: "signed by a revoked key" }),
    encryptionKeys: await openpgp.readKey({ armoredKey: await ownPublicKey(manager) }), signingKeys: alice
  });
  await addContact(manager, armorOf(alice), { verify: true });
  const reader = await openManager(manager);
  await reader.locator("#sender-contact").selectOption({ index: 1 });
  await expect(reader.locator("#sender-trust-status")).toHaveText("Verified contact");
  await reader.locator("#package-details > summary").click();
  await reader.locator("#encrypted-package").fill(armored);
  await reader.locator("#decrypt").click();
  await expect(reader.locator("#decrypted-message")).toHaveText("signed by a revoked key");

  // Held after the sender's keys were collected: decryption itself is what waits.
  await holdNextCrypto(reader, ["unwrapKey", "deriveKey", "deriveBits", "encrypt", "decrypt"]);
  await reader.locator("#decrypt").click();
  await isHeld(reader);
  await manager.locator("#recipient-public-key").fill(await revokedCopy(alice));
  await manager.locator("#import-recipient-key").click();
  await expect(manager.locator("#recipient-trust-status")).toHaveText("Key revoked");
  await letGo(reader);
  await expect(reader.locator("#decrypted-message")).not.toContainText("signed by a revoked key");
  await expect(reader.locator("#operation-status")).not.toContainText("verified contact");
  await expect(reader.locator("#sender-trust-status")).toHaveText("Key revoked");
});

test("9: a message on screen is hidden when its sender's verification is withdrawn elsewhere", async ({ context, extensionId }) => {
  const manager = await createIdentity(context, extensionId, "First", ME);
  await addContact(manager, armorOf(await newKey(ALICE)), { verify: true });
  const reader = await openManager(manager);
  await showDecrypted(reader, "still on screen");
  await manager.locator("#verify-recipient-key").click();
  await expect(manager.locator("#recipient-trust-status")).toHaveText("Unverified");
  await expect(reader.locator("#decrypted-message")).not.toContainText("still on screen");
});

test("10: another compose window's recipients are never picked up", async ({ context, extensionId }) => {
  await createIdentity(context, extensionId, "First", ME);
  const mail = await openMail(context, ME, ["other-window@example.test"]);
  await mail.evaluate(() => {
    // A second editor with no recipient fields of its own, beside the first.
    const reply = document.createElement("div");
    reply.id = "reply";
    const box = document.createElement("div");
    for (const [name, value] of Object.entries({ contenteditable: "true", role: "textbox", g_editable: "true" })) box.setAttribute(name, value);
    reply.append(box);
    document.body.append(reply);
  });
  await mail.locator("#reply").getByRole("button", { name: "Encrypt with Gmail E2EE" }).click();
  await expect(composeFrame(mail).locator("#compose-encrypt")).toBeVisible();
  await mail.waitForTimeout(500);
  await expect(composeFrame(mail).locator("#compose-recipients")).toHaveValue("");
});

test("12: changing the recipients withdraws text encrypted for the earlier ones", async ({ context, extensionId }) => {
  await createIdentity(context, extensionId, "First", ME);
  const mail = await openMail(context, ME, [ME]);
  await mail.evaluate(() => {
    const body = document.querySelector("#body")!;
    body.addEventListener("input", () => { if (!body.textContent!.includes("LEFTOVER")) body.prepend("LEFTOVER plain text "); });
  });
  await mail.getByRole("button", { name: "Encrypt with Gmail E2EE" }).click();
  const frame = composeFrame(mail);
  await writeMessage(frame, "for me only");
  await frame.locator("#compose-encrypt").click();
  await expect(frame.locator("#compose-fallback")).toBeVisible();
  await frame.locator("#compose-recipients").fill(ALICE.email);
  await expect(frame.locator("#compose-fallback")).toBeHidden();
  await expect(frame.locator("#compose-armored")).toHaveValue("");
});

test("13: if Gmail replaces its editor during insertion, the message is kept", async ({ context, extensionId }) => {
  await createIdentity(context, extensionId, "First", ME);
  const mail = await openMail(context, ME, [ME]);
  await mail.evaluate(() => {
    const body = document.querySelector("#body")!;
    body.addEventListener("input", () => {
      const blank = body.cloneNode(false) as Element;
      blank.removeAttribute("data-gmail-e2ee");
      body.replaceWith(blank);
    }, { once: true });
  });
  await mail.getByRole("button", { name: "Encrypt with Gmail E2EE" }).click();
  const frame = composeFrame(mail);
  await writeMessage(frame, "do not lose me");
  await frame.locator("#compose-encrypt").click();
  await expect(frame.locator("#compose-problems")).toContainText("did not take the encrypted text");
  await expect(frame.locator("#compose-text")).toHaveValue("do not lose me");
});

test("a message still goes through after all of these checks", async ({ context, extensionId }) => {
  await createIdentity(context, extensionId, "First", ME);
  expect(await composeEncrypted(await openMail(context, ME, [ME]), "hello")).toContain("BEGIN PGP MESSAGE");
});
