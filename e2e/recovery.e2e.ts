// The recovery code in the key manager. The rules for the copy itself are in tests/recovery.test.ts.
import { readFile } from "node:fs/promises";
import type { Page } from "@playwright/test";
import { generateIdentityKey } from "../src/pgp/keys";
import {
  addContact, composeEncrypted, createIdentity, everythingThePageSaw, expect, openMail, PASSPHRASE, test, viewerFrame
} from "./fixtures";

const ME = "pavel@example.test";
const NEW = "a completely different one";
const SAVED = { name: "backup.json", mimeType: "application/json" };

const open = (manager: Page, id: string) =>
  manager.locator(`#${id}`).evaluate((details: HTMLDetailsElement) => { details.open = true; });

const stored = (page: Page, key: string) => page.evaluate((name) => new Promise<string | undefined>((resolve, reject) => {
  const request = indexedDB.open("gmail-e2ee-openpgp");
  request.onerror = () => reject(request.error);
  request.onsuccess = () => {
    const get = request.result.transaction("identity-vault").objectStore("identity-vault").get(name);
    get.onsuccess = () => { request.result.close(); resolve(JSON.stringify(get.result)); };
  };
}), key);

async function showCode(manager: Page): Promise<string> {
  await open(manager, "advanced-key-options");
  await manager.locator("#recovery-passphrase").fill(PASSPHRASE);
  await manager.locator("#create-recovery-code").click();
  await expect(manager.locator("#recovery-code")).toHaveText(/^([0-9A-Z]{4}-){7}[0-9A-Z]{4}$/);
  return (await manager.locator("#recovery-code").textContent())!;
}

async function turnOn(manager: Page): Promise<string> {
  const code = await showCode(manager);
  await manager.locator("#confirm-recovery-code").fill(code);
  await manager.locator("#confirm-recovery").click();
  await expect(manager.locator("#operation-status")).toContainText("Recovery is on.");
  return code;
}

async function lock(manager: Page): Promise<void> {
  await manager.locator("#vault-action").click();
  await expect(manager.locator("#vault-status")).toHaveText("Vault locked");
}

async function unlock(manager: Page, passphrase: string): Promise<void> {
  await manager.locator("#vault-passphrase").fill(passphrase);
  await manager.locator("#vault-action").click();
}

async function submitRecovery(manager: Page, code: string, passphrase = NEW, again = passphrase): Promise<void> {
  await open(manager, "recover-options");
  await manager.locator("#recover-code").fill(code);
  await manager.locator("#recover-passphrase").fill(passphrase);
  await manager.locator("#recover-passphrase-again").fill(again);
  await manager.locator("#recover").click();
}

async function rotate(manager: Page, code = ""): Promise<void> {
  await open(manager, "advanced-key-options");
  await manager.locator("#rotate-passphrase").fill(PASSPHRASE);
  if (code) await manager.locator("#rotate-recovery-code").fill(code);
  await manager.locator("#rotate-key").click();
  await manager.locator("#confirm-vault-action").click();
}

test("the code brings back the identity, contacts and mail under a new passphrase", async ({ context, extensionId }) => {
  const logged: string[] = [];
  context.on("console", (message) => logged.push(message.text()));
  const manager = await createIdentity(context, extensionId, "Pavel", ME);
  const alice = (await generateIdentityKey({ name: "Alice", email: "alice@example.test" })).toPublic().armor();
  await addContact(manager, alice, { verify: true });
  const mail = await openMail(context, ME, [ME]);
  await composeEncrypted(mail, "written before it was forgotten");
  await mail.locator("#send").click();
  const reader = viewerFrame(mail);
  await expect(reader.locator("#viewer-text")).toHaveText("written before it was forgotten");

  await expect(manager.locator("#recovery-status")).toBeHidden();
  const code = await turnOn(manager);
  await expect(manager.locator("#recovery-status")).toContainText("Recovery code: on since");
  await expect(manager.locator("#recovery-code")).toBeEmpty();
  const fingerprint = (await manager.locator("#identity-fingerprint").textContent())!;
  await lock(manager);
  await expect(reader.locator("#viewer-text")).toBeHidden();

  // Typed the way people type.
  await submitRecovery(manager, code.toLowerCase().replaceAll("-", " "));
  await expect(manager.locator("#confirmation-message")).toContainText(`Pavel <${ME}>`);
  await expect(manager.locator("#confirmation-message")).toContainText(fingerprint);
  await expect(manager.locator("#keep-locked-vault")).toHaveCount(0);
  await manager.locator("#confirm-vault-action").click();
  await expect(manager.locator("#operation-status")).toContainText("Identity recovered. Unlock with your new passphrase");
  await expect(manager.locator("#vault-status")).toHaveText("Vault locked");
  await expect(manager.locator("#vault-passphrase")).toBeFocused();
  expect(await manager.locator('input[type="password"], .recovery-code-input').evaluateAll((inputs) =>
    (inputs as HTMLInputElement[]).map((input) => input.value).join(""))).toBe("");

  await unlock(manager, PASSPHRASE);
  await expect(manager.locator("#operation-status")).toContainText("Unable to unlock");
  await unlock(manager, NEW);
  await expect(manager.locator("#identity-fingerprint")).toHaveText(fingerprint);
  await expect(manager.locator("#recovery-status")).toContainText("on since");
  await expect(reader.locator("#viewer-text")).toHaveText("written before it was forgotten");
  await manager.locator("#recipient-contact").selectOption({ index: 1 });
  await expect(manager.locator("#recipient-trust-status")).toHaveText("Verified contact");

  // The code was on the key manager page and on paper, and nowhere else.
  const session = await manager.evaluate(async () => JSON.stringify([await chrome.storage.session.get(), await chrome.storage.local.get(), { ...localStorage }]));
  const everywhere = [await everythingThePageSaw(mail), logged.join("\n"), session, await stored(manager, "default"), await stored(manager, "recovery")].join("\n");
  for (const secret of [code, code.replaceAll("-", ""), NEW]) expect(everywhere).not.toContain(secret);
});

test("nothing is saved until the code has been typed back, and it can be turned off again", async ({ context, extensionId }) => {
  const manager = await createIdentity(context, extensionId, "Pavel", ME);
  await open(manager, "advanced-key-options");
  await manager.locator("#recovery-passphrase").fill("not the right passphrase");
  await manager.locator("#create-recovery-code").click();
  await expect(manager.locator("#recovery-passphrase")).toHaveAccessibleDescription("This is not your vault passphrase. Nothing was changed.");
  await expect(manager.locator("#confirm-recovery-form")).toBeHidden();

  const abandoned = await showCode(manager);
  // A typing mistake keeps what was typed, so that it can be corrected.
  const mistyped = `${abandoned[0] === "A" ? "B" : "A"}${abandoned.slice(1)}`;
  await manager.locator("#confirm-recovery-code").fill(mistyped);
  await manager.locator("#confirm-recovery").click();
  await expect(manager.locator("#confirm-recovery-code")).toHaveAccessibleDescription(/There is a typing mistake/);
  await expect(manager.locator("#confirm-recovery-code")).toHaveValue(mistyped);
  await manager.locator("#cancel-recovery").click();
  expect(await stored(manager, "recovery")).toBeUndefined();
  // The code of an earlier try is a real code, but not this one.
  await showCode(manager);
  await manager.locator("#confirm-recovery-code").fill(abandoned);
  await manager.locator("#confirm-recovery").click();
  await expect(manager.locator("#confirm-recovery-code")).toHaveAccessibleDescription("This is not the code shown above.");
  expect(await stored(manager, "recovery")).toBeUndefined();
  // A lock takes the code off the screen. With recovery off, the locked page does not mention it.
  await lock(manager);
  await expect(manager.locator("#recovery-code")).toBeEmpty();
  await expect(manager.locator("#recover-options")).toBeHidden();

  await unlock(manager, PASSPHRASE);
  await expect(manager.locator("#vault-status")).toHaveText("Vault unlocked");
  await turnOn(manager);
  await manager.locator("#recovery-passphrase").fill("not the right passphrase");
  await manager.locator("#turn-off-recovery").click();
  await expect(manager.locator("#recovery-passphrase")).toHaveAccessibleDescription("This is not your vault passphrase. Nothing was changed.");
  await expect(manager.locator("#recovery-status")).toBeVisible();
  await manager.locator("#recovery-passphrase").fill(PASSPHRASE);
  await manager.locator("#turn-off-recovery").click();
  await expect(manager.locator("#operation-status")).toContainText("Recovery is off");
  await expect(manager.locator("#recovery-status")).toBeHidden();
  expect(await stored(manager, "recovery")).toBeUndefined();
});

test("a wrong code, unequal passphrases or a second thought change nothing", async ({ context, extensionId }) => {
  const manager = await createIdentity(context, extensionId, "Pavel", ME);
  const replaced = await turnOn(manager);
  const code = await turnOn(manager);
  await lock(manager);
  const before = [await stored(manager, "default"), await stored(manager, "recovery")];

  await submitRecovery(manager, code.slice(0, -1));
  await expect(manager.locator("#recover-code")).toHaveAccessibleDescription("A recovery code has 32 letters and digits. This one has 31.");
  await submitRecovery(manager, code, NEW, `${NEW}!`);
  await expect(manager.locator("#recover-passphrase-again")).toHaveAccessibleDescription("The two new passphrases are not the same.");
  await submitRecovery(manager, code, "short");
  await expect(manager.locator("#recover-passphrase")).toHaveAccessibleDescription("The passphrase must have at least 12 characters.");
  // The code from before it was replaced.
  await submitRecovery(manager, replaced);
  await expect(manager.locator("#recover-code")).toHaveAccessibleDescription("This recovery code does not open the recovery copy. Nothing was changed.");
  await submitRecovery(manager, code);
  await manager.locator('#vault-confirmation button[value="cancel"]').click();
  await expect(manager.locator("#operation-status")).toHaveText("Nothing was recovered or changed.");
  expect([await stored(manager, "default"), await stored(manager, "recovery")]).toEqual(before);

  // Another window remembers the passphrase after all, while this one is still asking.
  await submitRecovery(manager, code);
  await expect(manager.locator("#confirm-vault-action")).toBeVisible();
  const other = await context.newPage();
  await other.goto(manager.url());
  await unlock(other, PASSPHRASE);
  await expect(other.locator("#vault-status")).toHaveText("Vault unlocked");
  await manager.locator("#confirm-vault-action").click();
  await expect(manager.locator("#operation-status")).toContainText(/unlocked in another window meanwhile. Nothing was recovered|Unlocked from another window/);
  await expect(manager.locator("#vault-status")).toHaveText("Vault unlocked");
  expect([await stored(manager, "default"), await stored(manager, "recovery")]).toEqual(before);
  await expect(other.locator("#vault-status")).toHaveText("Vault unlocked");
});

test("a rotation renews the copy with the code, and says so if it was left out", async ({ context, extensionId }) => {
  const manager = await createIdentity(context, extensionId, "Pavel", ME);
  const old = await turnOn(manager);
  const code = await turnOn(manager);
  const first = await stored(manager, "default");
  await rotate(manager, old);
  await expect(manager.locator("#rotate-recovery-code")).toHaveAccessibleDescription("This is not your recovery code. The key was not rotated.");
  expect(await stored(manager, "default")).toBe(first);

  await rotate(manager, code);
  await expect(manager.locator("#operation-status")).toHaveText(/^Key rotated\. .*earlier mail\.$/);
  await expect(manager.locator("#recovery-status")).toContainText("on since");
  const second = (await manager.locator("#identity-fingerprint").textContent())!;

  await rotate(manager);
  await expect(manager.locator("#operation-status")).toContainText("Your recovery code is now out of date.");
  await expect(manager.locator("#recovery-status")).toHaveText("Recovery code: out of date");
  const third = (await manager.locator("#identity-fingerprint").textContent())!;
  await lock(manager);

  // Going back to the copy would lose the newest key, so the locked vault can be kept first.
  await submitRecovery(manager, code);
  const question = manager.locator("#confirmation-message");
  await expect(question).toContainText(second);
  await expect(question).toContainText(`a key that the recovery copy lacks: ${third}`);
  const [download] = await Promise.all([manager.waitForEvent("download"), manager.locator("#keep-locked-vault").click()]);
  const kept = await readFile((await download.path())!);
  await manager.locator("#confirm-vault-action").click();
  await expect(manager.locator("#operation-status")).toContainText("Identity recovered.");
  await unlock(manager, NEW);
  await expect(manager.locator("#identity-fingerprint")).toHaveText(second);

  // The passphrase is remembered after all: the kept file brings the newest key back.
  await open(manager, "backup-options");
  await manager.locator("#restore-file").setInputFiles({ ...SAVED, buffer: kept });
  await manager.locator("#restore-passphrase").fill(PASSPHRASE);
  await manager.locator("#restore-backup").click();
  await manager.locator("#confirm-vault-action").click();
  await expect(manager.locator("#operation-status")).toContainText("Backup restored and unlocked.");
  await expect(manager.locator("#identity-fingerprint")).toHaveText(third);
});

test("a recovery file and the code bring the identity to another browser", async ({ context, extensionId, otherUser }) => {
  const manager = await createIdentity(context, extensionId, "Pavel", ME);
  const fingerprint = (await manager.locator("#identity-fingerprint").textContent())!;
  const code = await turnOn(manager);
  const [download] = await Promise.all([manager.waitForEvent("download"), manager.locator("#download-recovery").click()]);
  const file = await readFile((await download.path())!);
  expect(file.toString()).not.toContain(code);

  // First over somebody else's identity, whose own recovery code ends with it.
  const theirs = await createIdentity(otherUser.context, otherUser.extensionId, "Mallory", "mallory@example.test");
  await turnOn(theirs);
  await lock(theirs);
  await open(theirs, "backup-options");
  await theirs.locator("#recover-file").setInputFiles({ ...SAVED, buffer: file });
  await theirs.locator("#recover-file-code").fill(code);
  await theirs.locator("#recover-file-passphrase").fill(NEW);
  await theirs.locator("#recover-file-passphrase-again").fill(NEW);
  await theirs.locator("#recover-from-file").click();
  await expect(theirs.locator("#confirmation-message")).toContainText("A different identity is saved in this browser now.");
  await theirs.locator("#confirm-vault-action").click();
  await expect(theirs.locator("#operation-status")).toContainText("Identity recovered.");
  expect(await stored(theirs, "recovery")).toBeUndefined();
  await unlock(theirs, NEW);
  await expect(theirs.locator("#identity-fingerprint")).toHaveText(fingerprint);
  await expect(theirs.locator("#recovery-status")).toBeHidden();
});
