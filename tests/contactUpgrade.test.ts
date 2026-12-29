// Contact databases saved by earlier versions, and tabs still running an older version.
import { IDBFactory } from "fake-indexeddb";
import { beforeAll, describe, expect, test } from "vitest";
import type { Contact } from "../src/contacts/contact";
import { contactSigners } from "../src/contacts/signers";
import { generateIdentityKey } from "../src/pgp/keys";
import { CONTACT_DATABASE_NAME, ContactStore } from "../src/storage/contactStorage";

const ALICE = { name: "Alice", email: "alice@example.test" };
const BOB = { name: "Bob", email: "bob@example.test" };
const REVOKED = "A".repeat(40);

/** As saved by the current code: one contact who replaced a verified key, and one never verified. */
let records: Contact[];
let replacedFingerprint: string;

beforeAll(async () => {
  const store = new ContactStore(new IDBFactory());
  const [first, second, bob] = await Promise.all([generateIdentityKey(ALICE), generateIdentityKey(ALICE), generateIdentityKey(BOB)]);
  const verify = (contact: Contact) => store.setVerified(contact.id, contact.revision, contact.key.fingerprint, true);
  const saved = await verify(await store.create(ALICE.name, ALICE.email, first.toPublic().armor()));
  replacedFingerprint = saved.key.fingerprint;
  await verify(await store.updateKey(saved.id, saved.revision, second.toPublic().armor()));
  await store.create(BOB.name, BOB.email, bob.toPublic().armor());
  records = await store.list();
});

function open(factory: IDBFactory, version?: number, upgrade?: (database: IDBDatabase) => void): Promise<IDBDatabase> {
  return new Promise((resolve, reject) => {
    const request = factory.open(CONTACT_DATABASE_NAME, version);
    request.onupgradeneeded = () => upgrade?.(request.result);
    request.onsuccess = () => resolve(request.result);
    request.onerror = () => reject(request.error);
  });
}

/** The database exactly as an earlier version created it. */
async function savedBy(version: 1 | 2 | 3, contents: unknown[] = records): Promise<IDBFactory> {
  const factory = new IDBFactory();
  (await open(factory, version, (database) => {
    const contacts = database.createObjectStore("contacts", { keyPath: "id" });
    contacts.createIndex("email", "email", { unique: true });
    contacts.createIndex("fingerprint", "key.fingerprint", { unique: true });
    for (const record of contents) contacts.put(record);
    if (version >= 2) database.createObjectStore("revoked-keys").put({ recordedAt: new Date().toISOString() }, REVOKED);
    if (version >= 3) {
      database.createObjectStore("verified-messages", { keyPath: ["digest", "reader", "signerFingerprint", "contactId"] })
        .createIndex("contactId", "contactId");
    }
  })).close();
  return factory;
}

async function versionOf(factory: IDBFactory): Promise<number> {
  const database = await open(factory);
  database.close();
  return database.version;
}

describe.each([1, 2, 3] as const)("a contact database saved by version %i", (version) => {
  test("keeps every contact, verification and key change", async () => {
    const factory = await savedBy(version);
    const store = new ContactStore(factory);
    expect(await store.list()).toEqual(records);
    expect(await versionOf(factory)).toBe(4);
    const alice = (await store.list()).find((contact) => contact.email === ALICE.email)!;
    expect(alice.key.status).toBe("verified");
    // The verified key still vouches for mail, and the replaced one is still known as replaced.
    const signers = await contactSigners(alice);
    expect(signers.map((signer) => signer.kind)).toContain("contact");
    expect(alice.key.changes.map((change) => change.previousFingerprint)).toContain(replacedFingerprint);
    if (version >= 2) expect(await store.isRevoked(REVOKED)).toBe(true);
  });

  test("can be changed afterwards, and is not upgraded again", async () => {
    const factory = await savedBy(version);
    const bob = (await new ContactStore(factory).list()).find((contact) => contact.email === BOB.email)!;
    await new ContactStore(factory).setVerified(bob.id, bob.revision, bob.key.fingerprint, true);
    const again = await new ContactStore(factory).list();
    expect(again.find((contact) => contact.email === BOB.email)!.key.status).toBe("verified");
    expect(again).toHaveLength(records.length);
  });

  test("still sets a damaged contact apart instead of losing the others", async () => {
    const [alice, bob] = records;
    const damaged = { ...bob, revision: "not a number" };
    const readable = await new ContactStore(await savedBy(version, [alice, damaged])).listReadable();
    expect(readable.contacts).toEqual([alice]);
    expect(readable.damaged).toHaveLength(1);
  });

  test("is upgraded once when two tabs open it at the same moment", async () => {
    const factory = await savedBy(version);
    const lists = await Promise.all([1, 2, 3].map(() => new ContactStore(factory).list()));
    for (const list of lists) expect(list).toEqual(records);
  });

  test("waits for another tab that is using it, instead of failing", async () => {
    const factory = await savedBy(version);
    const busy = await open(factory);
    setTimeout(() => busy.close(), 300);
    expect(await new ContactStore(factory).list()).toEqual(records);
  });
});

test("an upgrade that another tab keeps blocking says so, and works once that tab is gone", async () => {
  const factory = await savedBy(2);
  const stuck = await open(factory);
  const store = new ContactStore(factory);
  await expect(store.list()).rejects.toThrow("Another Gmail E2EE tab is keeping the saved contacts from being updated. Close or reload that tab");
  stuck.close();
  expect(await store.list()).toEqual(records);
  // The attempt that was given up on must not hold up the next upgrade in turn.
  (await open(factory, 5)).close();
}, 10_000);

test("a page older than the saved contacts asks for a reload and changes nothing", async () => {
  const factory = await savedBy(2);
  await new ContactStore(factory).list();
  // What a later version would do to the database while this page stays open.
  (await open(factory, 5, (database) => database.createObjectStore("added-later"))).close();
  const store = new ContactStore(factory);
  const [{ id, revision, key }] = records;
  for (const attempt of [() => store.list(), () => store.setVerified(id, revision, key.fingerprint, false), () => store.delete(id, revision)]) {
    await expect(attempt()).rejects.toThrow("saved by a newer version of Gmail E2EE than this page is running. They are safe. Reload this page.");
  }
  expect(await versionOf(factory)).toBe(5);
  const database = await open(factory);
  const kept = await new Promise<unknown[]>((resolve) => {
    const request = database.transaction("contacts").objectStore("contacts").getAll();
    request.onsuccess = () => resolve(request.result);
  });
  expect(kept).toHaveLength(records.length);
});
