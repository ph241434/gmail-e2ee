// Contacts in backups: what comes back, and what a restore must never change or trust again.
import { IDBFactory } from "fake-indexeddb";
import * as openpgp from "openpgp";
import { beforeAll, beforeEach, describe, expect, test, vi } from "vitest";
import { CONTACT_MAX_KEY_CHANGES, type Contact } from "../src/contacts/contact";
import { readContactBackup, type ContactBackup } from "../src/contacts/contactBackup";
import { resolveRecipients } from "../src/contacts/recipients";
import { createIdentityBackup, restoreIdentityBackup } from "../src/pgp/identityBackup";
import { createIdentityVault, type IdentityVault } from "../src/pgp/identityVault";
import { generateIdentityKey, parsePublicKey } from "../src/pgp/keys";
import { CONTACT_DATABASE_NAME, ContactStore } from "../src/storage/contactStorage";

const PASSPHRASE = "contact backup passphrase";
const ALICE = { name: "Alice", email: "alice@example.test" };
const ALICE_WORK = { name: "Alice", email: "alice@work.test" };
const BOB = { name: "Bob", email: "bob@example.test" };

let vault: IdentityVault;
let alice: openpgp.PrivateKey;
let aliceNew: openpgp.PrivateKey;
let bob: openpgp.PrivateKey;
let aliceRevoked: string;
/** Two copies of one key: with both of Alice's addresses, and after she withdrew the one for work. */
let bothAddresses: string;
let workWithdrawn: string;
/** Two more copies of `bob`: after its owner replaced the encryption subkey, and after one was only added. */
let subkeyReplaced: string;
let subkeyAdded: string;
let oldSubkey: string;
let newSubkey: string;

const armor = (key: openpgp.PrivateKey) => key.toPublic().armor();

beforeAll(async () => {
  [{ vault }, alice, aliceNew, bob] = await Promise.all([
    createIdentityVault({ name: "Pavel", email: "pavel@example.test" }, PASSPHRASE),
    generateIdentityKey(ALICE), generateIdentityKey(ALICE), generateIdentityKey(BOB)
  ]);
  aliceRevoked = (await openpgp.revokeKey({ key: alice, format: "object" })).publicKey.armor();
  const two = (await openpgp.generateKey({ userIDs: [ALICE, ALICE_WORK], type: "ecc", curve: "curve25519Legacy", format: "object" })).privateKey;
  bothAddresses = armor(two);
  const work = two.users.findIndex((user) => user.userID?.email === ALICE_WORK.email);
  const withdrawn = await openpgp.readKey({ armoredKey: bothAddresses });
  withdrawn.users[work] = await (withdrawn.users[work] as unknown as {
    revoke(key: unknown): Promise<openpgp.User>;
  }).revoke(two.keyPacket);
  workWithdrawn = withdrawn.armor();
  const changed = await bob.addSubkey({ type: "ecc", curve: "curve25519Legacy" } as never);
  [oldSubkey, newSubkey] = changed.subkeys.map((subkey) => subkey.getFingerprint());
  subkeyAdded = armor(changed);
  changed.subkeys[0] = await changed.subkeys[0].revoke(changed.keyPacket as never);
  subkeyReplaced = armor(changed);
});

let here: ContactStore;
let factory: IDBFactory;

beforeEach(() => {
  factory = new IDBFactory();
  here = new ContactStore(factory);
});

const newStore = () => new ContactStore(new IDBFactory());
const verify = (store: ContactStore, contact: Contact, verified = true) =>
  store.setVerified(contact.id, contact.revision, contact.key.fingerprint, verified);
const update = (store: ContactStore, contact: Contact, key: string) => store.updateKey(contact.id, contact.revision, key);

async function add(store: ContactStore, { name, email }: typeof ALICE, key: string, verified = true): Promise<Contact> {
  const contact = await store.create(name, email, key);
  return verified ? verify(store, contact) : contact;
}

/** Through a real backup file, so every test also covers sealing and reading it. */
async function backUp(store: ContactStore): Promise<ContactBackup> {
  const { damaged: _, ...contents } = await store.exportBackup();
  const text = await createIdentityBackup(vault, PASSPHRASE, contents);
  return readContactBackup((await restoreIdentityBackup(text, PASSPHRASE)).contacts);
}

async function restore(store: ContactStore, backup: ContactBackup) {
  const prepared = await store.prepareRestore(backup);
  await store.restore(prepared);
  return prepared.plan;
}

/** The subkey a message to this address is encrypted to, or undefined if nothing can be encrypted. */
async function encryptsTo(store: ContactStore, email: string): Promise<string | undefined> {
  const [recipient] = (await resolveRecipients(store, [email])).ready;
  return recipient && (await recipient.key.getEncryptionKey()).getFingerprint();
}

/** Lets the clock move on, so that "later" is never the same millisecond. */
const later = () => new Promise((done) => setTimeout(done, 5));

describe("round trip", () => {
  test("a lost profile gets contacts, verifications, revocations and key history back", async () => {
    const lost = newStore();
    await update(lost, await add(lost, ALICE, armor(alice)), armor(aliceNew));
    await add(lost, BOB, armor(bob));
    const stranger = await openpgp.revokeKey({ key: await generateIdentityKey({ name: "Eve", email: "eve@example.test" }), format: "object" });
    await lost.learnRevocation(stranger.publicKey.armor());

    const plan = await restore(here, await backUp(lost));
    expect(plan).toMatchObject({ withdrawn: [], different: [] });
    expect(await here.list()).toEqual(await lost.list());
    const [restoredAlice, restoredBob] = await here.list();
    expect(restoredAlice.key.status).toBe("changed");
    expect(restoredAlice.key.changes[0].previousVerifiedAt).not.toBeNull();
    expect(restoredBob.key.status).toBe("verified");
    expect(await here.isRevoked(stranger.publicKey.getFingerprint().toUpperCase())).toBe(true);
  });

  test("the file shows no name, address, fingerprint or key of a contact", async () => {
    const contact = await add(here, ALICE, armor(alice));
    const text = await createIdentityBackup(vault, PASSPHRASE, await here.exportBackup());
    for (const hidden of [ALICE.name, ALICE.email, contact.key.fingerprint, contact.id, "PUBLIC KEY"]) expect(text).not.toContain(hidden);
  });

  test("restoring the same backup twice changes nothing the second time", async () => {
    await add(here, ALICE, armor(alice));
    const backup = await backUp(here);
    const before = await here.list();
    expect(await restore(here, backup)).toMatchObject({ added: [], withdrawn: [], different: [] });
    expect(await here.list()).toEqual(before);
  });

  test("a restored contact can be used and changed like any other", async () => {
    const lost = newStore();
    await add(lost, ALICE, armor(alice));
    await restore(here, await backUp(lost));
    const contact = (await here.findByEmail(ALICE.email))!;
    expect((await update(here, contact, armor(aliceNew))).key.status).toBe("changed");
  });
});

describe("revocation and withdrawal", () => {
  test("a key revoked here stays revoked, even if its contact was deleted", async () => {
    let contact = await add(here, ALICE, armor(alice));
    const backup = await backUp(here);
    contact = await update(here, contact, aliceRevoked);
    expect((await restore(here, backup)).different).toHaveLength(1);
    expect((await here.get(contact.id)).key.status).toBe("revoked");

    await here.delete(contact.id, contact.revision);
    const { added } = await restore(here, backup);
    expect(added[0].key).toMatchObject({ status: "revoked", verifiedAt: null });
    expect((await here.get(contact.id)).key.status).toBe("revoked");
  });

  test("a verification withdrawn here stays withdrawn", async () => {
    const contact = await add(here, ALICE, armor(alice));
    const backup = await backUp(here);
    await verify(here, contact, false);
    expect((await restore(here, backup)).different).toHaveLength(1);
    expect((await here.get(contact.id)).key).toMatchObject({ status: "unverified", verifiedAt: null });
  });

  test("a revocation known only to the backup ends trust here", async () => {
    const contact = await add(here, ALICE, armor(alice));
    const other = newStore();
    await other.learnRevocation(aliceRevoked);
    expect((await restore(here, await backUp(other))).withdrawn).toHaveLength(1);
    expect((await here.get(contact.id)).key).toMatchObject({ status: "revoked", verifiedAt: null });
    expect(await here.isRevoked(contact.key.fingerprint)).toBe(true);
  });

  test("a revocation in the backup also ends trust in a replaced key", async () => {
    let contact = await add(here, ALICE, armor(alice));
    contact = await verify(here, await update(here, contact, armor(aliceNew)));
    const other = newStore();
    await other.learnRevocation(aliceRevoked);
    await restore(here, await backUp(other));
    const { key } = await here.get(contact.id);
    expect(key.status).toBe("verified");
    expect(key.changes[0].previousVerifiedAt).toBeNull();
  });

  test("an address its owner withdrew is not trusted again, whichever side knows of it", async () => {
    // The backup knows.
    const mine = await add(here, ALICE_WORK, bothAddresses);
    const other = newStore();
    await add(other, ALICE, workWithdrawn);
    await restore(here, await backUp(other));
    expect((await here.get(mine.id)).key).toMatchObject({ status: "revoked", verifiedAt: null });

    // This browser knows, from a key that another contact has since replaced.
    const lost = newStore();
    await add(lost, ALICE_WORK, bothAddresses);
    const store = newStore();
    await update(store, await add(store, ALICE, workWithdrawn), armor(aliceNew));
    const { added } = await restore(store, await backUp(lost));
    expect(added[0].key).toMatchObject({ status: "revoked", verifiedAt: null });
  });

  test("an address withdrawn from a replaced key ends its trust for older mail", async () => {
    let contact = await add(here, ALICE_WORK, bothAddresses);
    const both = (await openpgp.reformatKey({ privateKey: aliceNew, userIDs: [ALICE, ALICE_WORK], format: "object" })).privateKey;
    contact = await verify(here, await update(here, contact, armor(both)));
    expect(contact.key.changes[0].previousVerifiedAt).not.toBeNull();
    const other = newStore();
    await add(other, ALICE, workWithdrawn);
    await restore(here, await backUp(other));
    const { key } = await here.get(contact.id);
    expect(key.status).toBe("verified");
    expect(key.changes[0].previousVerifiedAt).toBeNull();
  });

  test("a revocation that only a copy of the key carries is recorded for that key everywhere", async () => {
    const contact = await add(here, ALICE, armor(alice));
    const { contacts } = await here.exportBackup();
    const key = { ...contacts[0].key, publicKeyArmored: aliceRevoked, status: "revoked" as const, verifiedAt: null };
    await restore(here, { contacts: [{ ...contacts[0], key }], revoked: [] });
    expect((await here.get(contact.id)).key.status).toBe("revoked");
    expect(await here.isRevoked(contact.key.fingerprint)).toBe(true);
  });

  test("a verification withdrawn later in the backup is withdrawn here too, but not an earlier one", async () => {
    const contact = await add(here, ALICE, armor(alice));
    const other = newStore();
    await restore(other, await backUp(here));
    await later();
    const unverified = await verify(other, contact, false);
    const backup = await backUp(other);
    expect((await restore(here, backup)).withdrawn).toHaveLength(1);
    const now = await here.get(contact.id);
    expect(now.key).toMatchObject({ status: "unverified", verifiedAt: null });
    expect(unverified.key.status).toBe("unverified");

    await later();
    await verify(here, now);
    expect((await restore(here, backup)).withdrawn).toHaveLength(0);
    expect((await here.get(contact.id)).key.status).toBe("verified");
  });

  test("a new name in the backup does not count as a withdrawn verification", async () => {
    const contact = await add(here, ALICE, armor(alice), false);
    const other = newStore();
    await restore(other, await backUp(here));
    await later();
    await verify(here, contact);
    await later();
    await other.updateDetails(contact.id, contact.revision, "Alice Renamed", ALICE.email);
    expect(await restore(here, await backUp(other))).toMatchObject({ withdrawn: [], different: [{ name: "Alice Renamed" }] });
    expect((await here.get(contact.id)).key.status).toBe("verified");
  });

  test("a withdrawn verification still counts if the contact was renamed afterwards", async () => {
    const contact = await add(here, ALICE, armor(alice));
    const other = newStore();
    await restore(other, await backUp(here));
    await later();
    const { revision } = await verify(other, contact, false);
    await other.updateDetails(contact.id, revision, "Alice Renamed", ALICE.email);
    expect((await restore(here, await backUp(other))).withdrawn).toHaveLength(1);
  });

  test("a contact saved before decisions had their own date counts by its last change until then", async () => {
    const contact = await add(here, ALICE, armor(alice));
    const other = newStore();
    const { decidedAt: _, ...olderKey } = contact.key;
    const older = (updatedAt: string): ContactBackup => ({
      contacts: [{ ...contact, updatedAt, key: { ...olderKey, status: "unverified", verifiedAt: null } }], revoked: []
    });
    await restore(other, older(contact.createdAt));
    await later();
    const now = await verify(here, contact);
    await later();
    await other.updateDetails(contact.id, contact.revision, "Alice Renamed", ALICE.email);
    expect((await restore(here, await backUp(other))).withdrawn).toHaveLength(0);
    // Nothing shows whether this one was only renamed, so trust ends.
    expect((await restore(here, older(new Date(Date.parse(now.updatedAt) + 1).toISOString()))).withdrawn).toHaveLength(1);
  });

  test("a key that a contact here has replaced does not return as another contact's verified key", async () => {
    const lost = newStore();
    await add(lost, ALICE_WORK, bothAddresses);
    await update(here, await add(here, ALICE, bothAddresses), armor(aliceNew));
    const { added } = await restore(here, await backUp(lost));
    expect(added[0].key).toMatchObject({ status: "unverified", verifiedAt: null });
  });

  test("a key withdrawn here does not vouch for older mail through a restored contact's history", async () => {
    const lost = newStore();
    const both = (await openpgp.reformatKey({ privateKey: aliceNew, userIDs: [ALICE, ALICE_WORK], format: "object" })).privateKey;
    await update(lost, await add(lost, ALICE_WORK, bothAddresses), armor(both));
    await add(here, ALICE, bothAddresses, false);
    const { added } = await restore(here, await backUp(lost));
    expect(added[0].key.changes[0].previousVerifiedAt).toBeNull();
  });
});

describe("keys their owners have changed", () => {
  test("a subkey cancelled in the backup's copy is no longer used here, and the verification stays", async () => {
    const contact = await add(here, BOB, armor(bob));
    const other = newStore();
    await restore(other, await backUp(here));
    await update(other, (await other.list())[0], subkeyReplaced);
    expect(await encryptsTo(here, BOB.email)).toBe(oldSubkey);

    const backup = await backUp(other);
    expect(await restore(here, backup)).toMatchObject({ added: [], withdrawn: [], updated: [{ email: BOB.email }] });
    expect(await encryptsTo(here, BOB.email)).toBe(newSubkey);
    const now = await here.get(contact.id);
    expect(now.key).toMatchObject({ status: "verified", verifiedAt: contact.key.verifiedAt });
    expect(now.revision).toBe(contact.revision + 1);
    expect(await restore(here, backup)).toMatchObject({ withdrawn: [], updated: [] });
  });

  test("an earlier end of a key's lifetime in the backup counts here", async () => {
    const shorter = await openpgp.reformatKey({ privateKey: bob, userIDs: [BOB], keyExpirationTime: 86_400 * 365, format: "object" });
    const contact = await add(here, BOB, armor(bob));
    const other = newStore();
    await add(other, BOB, shorter.publicKey.armor());
    expect((await restore(here, await backUp(other))).updated).toHaveLength(1);
    const saved = await openpgp.readKey({ armoredKey: (await here.get(contact.id)).key.publicKeyArmored });
    expect(await saved.getExpirationTime()).toBeInstanceOf(Date);
  });

  test("a copy that cancels nothing is not taken from the backup", async () => {
    const contact = await add(here, BOB, armor(bob));
    const other = newStore();
    await add(other, BOB, subkeyAdded);
    expect(await restore(here, await backUp(other))).toMatchObject({ withdrawn: [], updated: [] });
    expect(await here.get(contact.id)).toEqual(contact);
  });

  test("a cancelled subkey is also updated in the key history", async () => {
    const replaced = await generateIdentityKey(BOB);
    const contact = await update(here, await add(here, BOB, armor(bob)), armor(replaced));
    const other = newStore();
    await add(other, BOB, subkeyReplaced);
    await restore(here, await backUp(other));
    const [change] = (await here.get(contact.id)).key.changes;
    expect(change.previousVerifiedAt).not.toBeNull();
    const [subkey] = (await openpgp.readKey({ armoredKey: change.previousPublicKeyArmored })).subkeys;
    expect(subkey.revocationSignatures).toHaveLength(1);
  });

  test("what an owner cancelled is remembered after the contact is deleted", async () => {
    const [mine, theirs] = [await add(here, ALICE_WORK, bothAddresses), await add(here, BOB, armor(bob))];
    const backup = await backUp(here);
    for (const [contact, key] of [[mine, workWithdrawn], [theirs, subkeyReplaced]] as const) {
      const { id, revision } = await update(here, contact, key);
      await here.delete(id, revision);
    }
    const { added } = await restore(here, backup);
    expect(added.map(({ email, key }) => [email, key.status])).toEqual([[ALICE_WORK.email, "revoked"], [BOB.email, "verified"]]);
    expect(await encryptsTo(here, ALICE_WORK.email)).toBeUndefined();
    expect(await encryptsTo(here, BOB.email)).toBe(newSubkey);
  });

  test("it is remembered through a backup too, and when an older copy is saved by hand", async () => {
    for (const [person, old, key] of [[ALICE_WORK, bothAddresses, workWithdrawn], [BOB, armor(bob), subkeyReplaced]] as const) {
      const { id, revision } = await update(here, await add(here, person, old), key);
      await here.delete(id, revision);
    }
    const lost = newStore();
    await restore(lost, await backUp(here));
    for (const store of [here, lost]) {
      await expect(store.create(ALICE.name, ALICE_WORK.email, bothAddresses)).rejects.toThrow("withdrew this address");
      const alone = await store.create(ALICE.name, ALICE.email, bothAddresses);
      await expect(store.updateDetails(alone.id, alone.revision, ALICE.name, ALICE_WORK.email)).rejects.toThrow("withdrew this address");
      await add(store, BOB, armor(bob));
      expect(await encryptsTo(store, BOB.email)).toBe(newSubkey);
    }
  });

  test("it counts from another contact's key history, however an older copy arrives", async () => {
    const bobBoth = (await openpgp.reformatKey({ privateKey: bob, userIDs: [BOB, ALICE_WORK], format: "object" })).privateKey;
    await update(here, await add(here, ALICE, workWithdrawn), armor(alice));
    await update(here, await add(here, BOB, subkeyReplaced), armor(await generateIdentityKey(BOB)));

    await expect(here.create(ALICE.name, ALICE_WORK.email, bothAddresses)).rejects.toThrow("withdrew this address");
    const work = await add(here, ALICE_WORK, armor(bobBoth));
    expect(await encryptsTo(here, ALICE_WORK.email)).toBe(newSubkey);
    await expect(update(here, work, bothAddresses)).rejects.toThrow("withdrew this address");
  });

  test("a contact saved from an older copy cannot be moved to a withdrawn address", async () => {
    const third = { name: "Alice", email: "alice@third.test" };
    const three = (await openpgp.generateKey({ userIDs: [ALICE, ALICE_WORK, third], type: "ecc", curve: "curve25519Legacy", format: "object" })).privateKey;
    const changed = await openpgp.readKey({ armoredKey: armor(three) });
    const work = changed.users.findIndex((user) => user.userID?.email === ALICE_WORK.email);
    changed.users[work] = await (changed.users[work] as unknown as { revoke(key: unknown): Promise<openpgp.User> }).revoke(three.keyPacket);
    await update(here, await add(here, ALICE, changed.armor()), armor(alice));
    const contact = await add(here, third, armor(three));
    await expect(here.updateDetails(contact.id, contact.revision, "Alice", ALICE_WORK.email)).rejects.toThrow("no user ID for");
  });

  test("it counts for a key that is used without saving it", async () => {
    const check = async (key: string) => here.checkUnsavedKey(await parsePublicKey(key));
    const first = async (key: string) => (await (await check(key)).key.getEncryptionKey()).getFingerprint();
    expect(await first(armor(bob))).toBe(oldSubkey);
    const contact = await update(here, await add(here, BOB, armor(bob)), subkeyReplaced);
    expect(await first(armor(bob))).toBe(newSubkey);
    await here.delete(contact.id, contact.revision);
    expect(await first(armor(bob))).toBe(newSubkey);

    const work = await update(here, await add(here, ALICE_WORK, bothAddresses), workWithdrawn);
    await here.delete(work.id, work.revision);
    expect((await check(bothAddresses)).emails).toEqual([ALICE.email]);
    const workOnly = await openpgp.readKey({ armoredKey: bothAddresses });
    workOnly.users = workOnly.users.filter((user) => user.userID?.email === ALICE_WORK.email);
    await expect(check(workOnly.armor())).rejects.toThrow("withdrew every address");

    await here.learnRevocation(aliceRevoked);
    await expect(check(armor(alice))).rejects.toThrow("revoked");
  });

  test("what is remembered names nobody, and nothing is kept of a key without cancellations", async () => {
    const { id, revision } = await update(here, await add(here, ALICE_WORK, bothAddresses), workWithdrawn);
    await here.delete(id, revision);
    const plain = await add(here, BOB, armor(bob));
    await here.delete(plain.id, plain.revision);
    const { withdrawals } = await here.exportBackup();
    expect(withdrawals).toHaveLength(1);
    expect(withdrawals![0].addresses).toHaveLength(1);
    expect(JSON.stringify(withdrawals)).not.toContain(ALICE_WORK.email);
    expect((await openpgp.readKey({ armoredKey: withdrawals![0].publicKeyArmored })).users).toHaveLength(0);
  });

  test("it is remembered for replaced keys, and when an older copy replaces another key", async () => {
    const both = (await openpgp.reformatKey({ privateKey: aliceNew, userIDs: [ALICE, ALICE_WORK], format: "object" })).privateKey;
    const contact = await update(here, await add(here, ALICE_WORK, bothAddresses), armor(both));
    const backup = await backUp(here);
    await here.delete(contact.id, contact.revision);
    for (const [person, old, key] of [[ALICE_WORK, bothAddresses, workWithdrawn], [BOB, armor(bob), subkeyReplaced]] as const) {
      const { id, revision } = await update(here, await add(here, person, old), key);
      await here.delete(id, revision);
    }
    const { added } = await restore(here, backup);
    expect(added[0].key.changes[0].previousVerifiedAt).toBeNull();
    await expect(update(here, await here.get(contact.id), bothAddresses)).rejects.toThrow("withdrew this address");

    const bobs = await add(here, BOB, armor(await generateIdentityKey(BOB)));
    await verify(here, await update(here, bobs, armor(bob)));
    expect(await encryptsTo(here, BOB.email)).toBe(newSubkey);
  });

  test("it is remembered when a damaged contact is deleted", async () => {
    const contact = await update(here, await add(here, BOB, armor(bob)), subkeyReplaced);
    const database = await new Promise<IDBDatabase>((resolve) => {
      const request = factory.open(CONTACT_DATABASE_NAME);
      request.onsuccess = () => resolve(request.result);
    });
    const store = database.transaction("contacts", "readwrite").objectStore("contacts");
    await new Promise((resolve) => { store.put({ ...contact, revision: 0 }).onsuccess = resolve; });
    database.close();
    await here.deleteDamaged(contact.id);
    expect((await here.exportBackup()).withdrawals).toHaveLength(1);
  });

  test("it is remembered when a full history drops the key", async () => {
    let contact = await update(here, await add(here, BOB, armor(bob)), subkeyReplaced);
    const pair = [await generateIdentityKey(BOB), await generateIdentityKey(BOB)].map(armor);
    for (let index = 0; index <= CONTACT_MAX_KEY_CHANGES; index += 1) contact = await update(here, contact, pair[index % 2]);
    expect(contact.key.changes).toHaveLength(CONTACT_MAX_KEY_CHANGES);
    expect((await here.exportBackup()).withdrawals).toHaveLength(1);
  });
});

describe("contacts already saved here", () => {
  test("a newer key, name and verification are kept, and the difference is reported", async () => {
    let contact = await add(here, ALICE, armor(alice));
    const backup = await backUp(here);
    contact = await verify(here, await update(here, contact, armor(aliceNew)));
    contact = await here.updateDetails(contact.id, contact.revision, "Alice Renamed", ALICE.email);
    const plan = await restore(here, backup);
    expect(plan).toMatchObject({ added: [], withdrawn: [] });
    expect(plan.different.map(({ email }) => email)).toEqual([ALICE.email]);
    expect(await here.get(contact.id)).toEqual(contact);
  });

  test("the same address or key under another ID is not duplicated or replaced", async () => {
    const contact = await add(here, ALICE, bothAddresses, false);
    const other = newStore();
    await add(other, ALICE, armor(aliceNew));
    await add(other, ALICE_WORK, bothAddresses);
    const plan = await restore(here, await backUp(other));
    expect(plan.added).toHaveLength(0);
    expect(plan.different).toHaveLength(2);
    expect(await here.list()).toEqual([contact]);
  });

  test("nothing is saved if a contact changed after the restore was prepared", async () => {
    const lost = newStore();
    await add(lost, BOB, armor(bob));
    const contact = await add(here, ALICE, armor(alice));
    const prepared = await here.prepareRestore(await backUp(lost));
    await verify(here, contact, false);
    await expect(here.restore(prepared)).rejects.toThrow("changed in another window");
    expect((await here.list()).map(({ email }) => email)).toEqual([ALICE.email]);
  });

  test("other windows are told about a restore", async () => {
    const lost = newStore();
    await add(lost, BOB, armor(bob));
    const changed = vi.fn();
    await restore(new ContactStore(factory, changed), await backUp(lost));
    expect(changed).toHaveBeenCalledOnce();
  });

  test("a damaged record is left out of a backup, and is not overwritten by one", async () => {
    const contact = await add(here, ALICE, armor(alice));
    const backup = await backUp(here);
    await add(here, BOB, armor(bob));
    const database = await new Promise<IDBDatabase>((resolve) => {
      const request = factory.open(CONTACT_DATABASE_NAME);
      request.onsuccess = () => resolve(request.result);
    });
    const store = database.transaction("contacts", "readwrite").objectStore("contacts");
    await new Promise((resolve) => { store.put({ ...contact, revision: 0 }).onsuccess = resolve; });
    database.close();
    expect(await here.exportBackup()).toMatchObject({ damaged: 1, contacts: [{ email: BOB.email }] });
    expect(await restore(here, backup)).toMatchObject({ added: [], different: [{ email: ALICE.email }] });
    expect((await here.listReadable()).damaged).toHaveLength(1);
  });
});

describe("checking a finished backup", () => {
  test("a recorded revocation that is not a fingerprint does not get into a backup", async () => {
    await add(here, ALICE, armor(alice));
    const database = await new Promise<IDBDatabase>((resolve) => {
      const request = factory.open(CONTACT_DATABASE_NAME);
      request.onsuccess = () => resolve(request.result);
    });
    const store = database.transaction("revoked-keys", "readwrite").objectStore("revoked-keys");
    await new Promise((resolve) => { store.put({}, "damaged").onsuccess = resolve; });
    database.close();
    expect(await backUp(here)).toMatchObject({ contacts: [{ email: ALICE.email }], revoked: [], unreadable: 0 });
  });

  test("a backup that could not be restored in full is not made", async () => {
    await add(here, ALICE, armor(alice));
    const { contacts } = await here.exportBackup();
    for (const contents of [
      { contacts, revoked: ["not a fingerprint"] },
      { contacts: [{ ...contacts[0], revision: 0 }], revoked: [] },
      { contacts, revoked: [], withdrawals: [{ fingerprint: contacts[0].key.fingerprint, publicKeyArmored: "", addresses: [] }] }
    ]) await expect(createIdentityBackup(vault, PASSPHRASE, contents)).rejects.toThrow("did not pass its check");
  });
});

describe("reading the contacts of a backup", () => {
  test("one bad contact is left out and counted, and does not block the others", async () => {
    await add(here, ALICE, armor(alice));
    await add(here, BOB, armor(bob));
    const { contacts, revoked } = await here.exportBackup();
    const wrongKey = { ...contacts[0], key: { ...contacts[0].key, publicKeyArmored: contacts[1].key.publicKeyArmored } };
    expect(await readContactBackup({ contacts: [wrongKey, contacts[1], null], revoked }))
      .toMatchObject({ contacts: [{ email: BOB.email }], unreadable: 2 });
  });

  test.each([undefined, {}, { contacts: [] }, { contacts: [], revoked: ["not a fingerprint"] }])(
    "a contact section in the wrong form is refused (%#)", async (section) => {
      await expect(readContactBackup(section)).rejects.toThrow("damaged");
    });
});
