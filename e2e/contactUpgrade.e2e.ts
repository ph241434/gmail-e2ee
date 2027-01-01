// Contact databases from earlier versions, and tabs left open across an update, in a real
// browser. The rules themselves are covered in tests/contactUpgrade.test.ts.
import type { Page } from "@playwright/test";
import { generateIdentityKey } from "../src/pgp/keys";
import { addContact, createIdentity, expect, openMessageTools, test } from "./fixtures";

const DATABASE = "gmail-e2ee-openpgp-contacts";
const ALICE = { name: "Alice", email: "alice@example.test" };
const NEWER = "Your contacts were saved by a newer version of Gmail E2EE than this page is running. They are safe. Reload this page.";

async function withVerifiedAlice(manager: Page): Promise<string> {
  await addContact(manager, (await generateIdentityKey(ALICE)).toPublic().armor(), { verify: true });
  return (await manager.locator("#recipient-fingerprint").textContent())!;
}

/** Puts the saved contacts back the way an earlier version stored them. */
function saveAsVersion(page: Page, version: number): Promise<void> {
  return page.evaluate(async ([name, version]) => {
    const done = <T>(request: IDBRequest<T>) => new Promise<T>((resolve, reject) => {
      request.onsuccess = () => resolve(request.result);
      request.onerror = () => reject(request.error);
    });
    const current = await done(indexedDB.open(name as string));
    const contacts = await done(current.transaction("contacts").objectStore("contacts").getAll());
    current.close();
    await done(indexedDB.deleteDatabase(name as string));
    const request = indexedDB.open(name as string, version as number);
    request.onupgradeneeded = () => {
      const store = request.result.createObjectStore("contacts", { keyPath: "id" });
      store.createIndex("email", "email", { unique: true });
      store.createIndex("fingerprint", "key.fingerprint", { unique: true });
      for (const contact of contacts) store.put(contact);
      if ((version as number) >= 2) request.result.createObjectStore("revoked-keys");
      if ((version as number) >= 3) {
        request.result.createObjectStore("verified-messages", { keyPath: ["digest", "reader", "signerFingerprint", "contactId"] })
          .createIndex("contactId", "contactId");
      }
    };
    (await done(request)).close();
  }, [DATABASE, version] as const);
}

const savedVersion = (page: Page) =>
  page.evaluate(async (name) => (await indexedDB.databases()).find((database) => database.name === name)?.version, DATABASE);

/** What a later version of the extension does to the database when another tab runs it first. */
const upgradeFurther = (page: Page) => page.evaluate((name) => new Promise<void>((resolve, reject) => {
  const request = indexedDB.open(name, 5);
  request.onsuccess = () => { request.result.close(); resolve(); };
  request.onerror = () => reject(request.error);
}), DATABASE);

for (const version of [1, 2, 3]) {
  test(`contacts saved by database version ${version} are still there, and still verified, after the upgrade`, async ({ context, extensionId }) => {
    const manager = await createIdentity(context, extensionId, "Pavel", "pavel@example.test");
    const fingerprint = await withVerifiedAlice(manager);
    await saveAsVersion(manager, version);
    expect(await savedVersion(manager)).toBe(version);

    await manager.reload();
    await expect(manager.locator("#recipient-contact option")).toHaveText(["Unsaved key", `Alice (${ALICE.email})`, "Yourself"]);
    expect(await savedVersion(manager)).toBe(4);
    await openMessageTools(manager);
    await manager.locator("#recipient-contact").selectOption({ index: 1 });
    await expect(manager.locator("#recipient-trust-status")).toHaveText("Verified contact");
    await expect(manager.locator("#recipient-fingerprint")).toHaveText(fingerprint);
    await expect(manager.locator("#contact-storage-problem")).toHaveCount(0);
  });
}

test("a key manager older than the saved contacts says to reload, and keeps saying it", async ({ context, extensionId }) => {
  const manager = await createIdentity(context, extensionId, "Pavel", "pavel@example.test");
  await withVerifiedAlice(manager);
  await upgradeFurther(manager);

  // In a tab that was already open, the next use of a contact fails with the reason.
  await openMessageTools(manager);
  await manager.locator("#recipient-contact").selectOption({ index: 0 });
  await manager.locator("#recipient-contact").selectOption({ index: 1 });
  await expect(manager.locator("#operation-status")).toContainText(NEWER);

  // While opening, other news replaces the status line, but the list still explains itself.
  await manager.reload();
  await expect(manager.locator("#operation-status")).toHaveText("Unlocked from another window.");
  await expect(manager.locator("#contact-storage-problem")).toContainText(NEWER);
  await expect(manager.locator("#contact-storage-problem")).toBeVisible();
  await expect(manager.locator("#recipient-contact option")).toHaveText(["Unsaved key", "Yourself"]);
  expect(await savedVersion(manager)).toBe(5);
});
