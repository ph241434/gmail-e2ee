// Regressions from the independent review of the Phase 5 changes. The numbers are that review's
// findings; those that need a browser are in e2e/review.e2e.ts.
import { IDBFactory } from "fake-indexeddb";
import * as openpgp from "openpgp";
import { describe, expect, test } from "vitest";
import type { Contact } from "../src/contacts/contact";
import { assertRecipientsUnchanged, resolveRecipients } from "../src/contacts/recipients";
import { readMessage } from "../src/contacts/readMessage";
import { contactSigners, describeSigner, listTrustedSigners } from "../src/contacts/signers";
import { importPrivateKey } from "../src/pgp/identityBackup";
import { createTemporaryIdentity } from "../src/pgp/identityVault";
import { generateIdentityKey, OPENPGP_CONFIG } from "../src/pgp/keys";
import { decryptMessage, encryptMessage } from "../src/pgp/message";
import { CONTACT_DATABASE_NAME, ContactStore } from "../src/storage/contactStorage";

const PASSPHRASE = "review test passphrase";
const ALICE = { name: "Alice", email: "alice@example.test" };
const BOB = { name: "Bob", email: "bob@example.test" };

const newStore = () => new ContactStore(new IDBFactory());
const setVerified = (store: ContactStore, contact: Contact, verified: boolean) =>
  store.setVerified(contact.id, contact.revision, contact.key.fingerprint, verified);
const update = (store: ContactStore, contact: Contact, armored: string) => store.updateKey(contact.id, contact.revision, armored);
const armorOf = (key: openpgp.Key) => key.toPublic().armor();
const revokedCopy = async (key: openpgp.PrivateKey) => (await openpgp.revokeKey({ key, format: "armored" })).publicKey;

async function verifiedContact(store: ContactStore, user: typeof ALICE, key: openpgp.PrivateKey): Promise<Contact> {
  return setVerified(store, await store.create(user.name, user.email, armorOf(key)), true);
}

/** One key carrying both addresses, Alice's first. */
async function sharedKey(): Promise<openpgp.PrivateKey> {
  return (await openpgp.generateKey({ userIDs: [ALICE, BOB], type: "ecc", curve: "curve25519Legacy", format: "object", config: OPENPGP_CONFIG })).privateKey;
}

/** The same key after its owner has withdrawn Alice's address and kept Bob's. */
async function withoutAlice(key: openpgp.PrivateKey): Promise<string> {
  const copy = await openpgp.readPrivateKey({ armoredKey: key.armor(), config: OPENPGP_CONFIG });
  const index = copy.users.findIndex((user) => user.userID?.email === ALICE.email);
  const user = copy.users[index] as unknown as {
    revoke(key: openpgp.AnyKeyPacket, reason: object, date: Date, config: openpgp.Config): Promise<openpgp.User>;
  };
  copy.users[index] = await user.revoke(copy.keyPacket, {}, new Date(), { ...openpgp.config, ...OPENPGP_CONFIG } as openpgp.Config);
  return armorOf(copy);
}

describe("3: a revocation follows the key, not the contact", () => {
  test("a key revoked under one contact stops vouching under every other", async () => {
    const store = newStore();
    const [shared, next, me] = await Promise.all([sharedKey(), generateIdentityKey(ALICE), createTemporaryIdentity(BOB)]);
    const mail = await encryptMessage("signed by K", [me.publicKey.key], shared);
    await update(store, await verifiedContact(store, ALICE, shared), armorOf(next));
    const bob = await verifiedContact(store, BOB, shared);
    await update(store, bob, await revokedCopy(shared));

    const signers = await listTrustedSigners(store, me);
    await expect(decryptMessage(mail, me.privateKey, signers.map((signer) => signer.key))).rejects.toThrow();
  });

  test("a revocation recorded in one contact's history blocks the same key saved for someone else", async () => {
    const store = newStore();
    const [shared, next] = await Promise.all([sharedKey(), generateIdentityKey(ALICE)]);
    const alice = await update(store, await verifiedContact(store, ALICE, shared), armorOf(next));
    await verifiedContact(store, BOB, shared);
    await update(store, alice, await revokedCopy(shared));
    expect((await resolveRecipients(store, [BOB.email])).problems).toEqual([{ email: BOB.email, reason: "key-revoked" }]);
    const bob = (await store.findByEmail(BOB.email))!;
    expect(await contactSigners(bob)).toEqual([]);
    await expect(setVerified(store, bob, true)).rejects.toThrow("revoked");
  });

  test("a revoked key stays revoked after its history entry is gone or its contact is deleted", async () => {
    const store = newStore();
    const [revoked, a, b] = await Promise.all([ALICE, ALICE, ALICE].map((user) => generateIdentityKey(user)));
    let contact = await update(store, await verifiedContact(store, ALICE, revoked), await revokedCopy(revoked));
    for (let count = 0; count < 21; count += 1) contact = await update(store, contact, armorOf(count % 2 ? b : a));
    expect(contact.key.changes.some((change) => change.previousFingerprint === revoked.getFingerprint().toUpperCase())).toBe(false);
    await expect(update(store, contact, armorOf(revoked))).rejects.toThrow("revoked");
    await store.delete(contact.id, contact.revision);
    await expect(store.create(ALICE.name, ALICE.email, armorOf(revoked))).rejects.toThrow("revoked");
  }, 30_000);

  test("a key verified for two people is not credited to whichever sorts first", async () => {
    const store = newStore();
    const [shared, next, me] = await Promise.all([sharedKey(), generateIdentityKey(ALICE), createTemporaryIdentity(BOB)]);
    await update(store, await verifiedContact(store, ALICE, shared), armorOf(next));
    await verifiedContact(store, BOB, shared);
    const armored = await encryptMessage("from one of them", [me.publicKey.key], shared);
    const read = () => listTrustedSigners(store, me).then((signers) =>
      readMessage({ armored, identity: me, signers, history: store, remember: true }));
    // Alice has replaced this key, so only Bob is credited, but the reader is told it was hers too.
    const message = await read();
    expect(message.signers.map((signer) => signer.email)).toEqual([BOB.email]);
    expect(message.description).toContain(`Signed by Bob <${BOB.email}>`);
    expect(message.description).toContain(`Alice <${ALICE.email}> used this same key before replacing it`);
  });
});

test("3: revocations saved before they were kept separately are carried over", async () => {
  const factory = new IDBFactory();
  const old = new ContactStore(new IDBFactory());
  const [alice, bob] = await Promise.all([generateIdentityKey(ALICE), generateIdentityKey(BOB)]);
  const records = [await update(old, await verifiedContact(old, ALICE, alice), await revokedCopy(alice)), await verifiedContact(old, BOB, bob)];
  await new Promise<void>((resolve, reject) => {
    const request = factory.open(CONTACT_DATABASE_NAME, 1);
    request.onerror = () => reject(request.error);
    request.onupgradeneeded = () => {
      const contacts = request.result.createObjectStore("contacts", { keyPath: "id" });
      contacts.createIndex("email", "email", { unique: true });
      contacts.createIndex("fingerprint", "key.fingerprint", { unique: true });
      for (const record of records) contacts.put(record);
    };
    request.onsuccess = () => { request.result.close(); resolve(); };
  });
  const store = new ContactStore(factory);
  expect(await store.list()).toEqual(records);
  expect(await store.isRevoked(records[0].key.fingerprint)).toBe(true);
  expect(await store.isRevoked(records[1].key.fingerprint)).toBe(false);
});

describe("4: what a key's owner withdraws is saved in every form", () => {
  test("withdrawing one address ends trust for that address only", async () => {
    const store = newStore();
    const shared = await sharedKey();
    const contact = await update(store, await verifiedContact(store, ALICE, shared), await withoutAlice(shared));
    expect(contact.key.verifiedAt).toBeNull();
    expect(await contactSigners(contact)).toEqual([]);
    expect((await resolveRecipients(store, [ALICE.email])).ready).toEqual([]);
    // It is still a readable contact, and an older copy cannot bring the address back.
    expect(await store.list()).toHaveLength(1);
    await expect(setVerified(store, await update(store, contact, armorOf(shared)), true)).rejects.toThrow();

    // The key itself was not revoked, so it can still be used for the other address.
    const current = (await store.list())[0];
    const moved = await store.updateDetails(current.id, current.revision, BOB.name, BOB.email);
    expect((await setVerified(store, moved, true)).key.status).toBe("verified");
  });

  test("withdrawing an address from a replaced key ends its trust for older mail", async () => {
    const store = newStore();
    const [shared, next] = await Promise.all([sharedKey(), generateIdentityKey(ALICE)]);
    const replaced = await update(store, await verifiedContact(store, ALICE, shared), armorOf(next));
    expect(await contactSigners(replaced)).toHaveLength(1);
    expect(await contactSigners(await update(store, replaced, await withoutAlice(shared)))).toEqual([]);
  });

  test.each([
    ["a revoked key without its user IDs", async (key: openpgp.PrivateKey) => {
      const bare = await openpgp.readKey({ armoredKey: await revokedCopy(key), config: OPENPGP_CONFIG });
      bare.users = [];
      bare.subkeys = [];
      return bare.armor();
    }],
    ["a separate revocation certificate", async (key: openpgp.PrivateKey) => {
      const revoked = await openpgp.readKey({ armoredKey: await revokedCopy(key), config: OPENPGP_CONFIG });
      return revoked.getRevocationCertificate() as Promise<string>;
    }]
  ])("%s is recorded, for current and replaced keys", async (_label, evidence) => {
    const store = newStore();
    const [first, second, other] = await Promise.all([ALICE, ALICE, ALICE].map((user) => generateIdentityKey(user)));
    let contact = await update(store, await verifiedContact(store, ALICE, first), armorOf(second));
    contact = await setVerified(store, contact, true);
    expect(await contactSigners(contact)).toHaveLength(2);
    await expect(update(store, contact, await evidence(other))).rejects.toThrow();
    expect(await contactSigners((await store.list())[0])).toHaveLength(2);

    contact = await update(store, contact, await evidence(first));
    expect((await contactSigners(contact)).map((signer) => signer.kind)).toEqual(["contact"]);
    contact = await update(store, contact, await evidence(second));
    expect(contact.key.status).toBe("revoked");
    expect(await contactSigners(contact)).toEqual([]);
  });
});

test("5: a message is not released to an encryption subkey its owner has since revoked", async () => {
  const store = newStore();
  const alice = await generateIdentityKey(ALICE);
  const contact = await verifiedContact(store, ALICE, alice);
  const { ready } = await resolveRecipients(store, [ALICE.email]);

  const renewed = await alice.addSubkey({ type: "ecc", curve: "curve25519Legacy", config: OPENPGP_CONFIG } as openpgp.SubkeyOptions);
  const old = renewed.subkeys[0] as unknown as {
    revoke(key: openpgp.AnyKeyPacket, reason: object, date: Date, config: openpgp.Config): Promise<openpgp.Subkey>;
  };
  renewed.subkeys[0] = await old.revoke(renewed.keyPacket, {}, new Date(), { ...openpgp.config, ...OPENPGP_CONFIG } as openpgp.Config);
  const updated = await update(store, contact, armorOf(renewed));
  expect(updated.key.status).toBe("verified");
  await expect(assertRecipientsUnchanged(store, ready)).rejects.toThrow("changed during encryption");
});

describe("11: history saved before addresses were recorded", () => {
  const legacy = (contact: Contact): Contact => ({
    ...contact,
    key: { ...contact.key, changes: contact.key.changes.map(({ previousName: _name, previousEmail: _email, ...change }) => change) }
  });

  test("a key with several addresses is not credited to a guessed one", async () => {
    const store = newStore();
    const [first, second] = await Promise.all([sharedKey(), sharedKey()]);
    const contact = await update(store, await verifiedContact(store, ALICE, first), armorOf(second));
    const moved = await store.updateDetails(contact.id, contact.revision, BOB.name, BOB.email);
    const [signer] = await contactSigners(legacy(moved));
    expect(signer.kind).toBe("contact-previous");
    expect(describeSigner(signer)).not.toContain(ALICE.email);
    expect(describeSigner(signer)).not.toContain(BOB.email);
  });

  test("an old key without a readable address does not stop mail from anyone else", async () => {
    const factory = new IDBFactory();
    const store = new ContactStore(factory);
    const [first, second, bob, me] = await Promise.all([
      generateIdentityKey(ALICE), generateIdentityKey(ALICE), generateIdentityKey(BOB), createTemporaryIdentity(BOB)
    ]);
    const damaged = legacy(await update(store, await verifiedContact(store, ALICE, first), armorOf(second)));
    await verifiedContact(store, BOB, bob);
    const bare = await openpgp.readKey({ armoredKey: armorOf(first), config: OPENPGP_CONFIG });
    bare.users = [];
    damaged.key.changes[0].previousPublicKeyArmored = bare.armor();
    await new Promise<void>((resolve, reject) => {
      const request = factory.open(CONTACT_DATABASE_NAME);
      request.onerror = () => reject(request.error);
      request.onsuccess = () => {
        const transaction = request.result.transaction("contacts", "readwrite");
        transaction.objectStore("contacts").put(damaged);
        transaction.oncomplete = () => { request.result.close(); resolve(); };
      };
    });
    const signers = await listTrustedSigners(store, me);
    expect(signers.map((signer) => signer.fingerprint)).toContain(bob.getFingerprint().toUpperCase());
  });
});

test("14: importing several private keys at once is refused, not cut down to the first", async () => {
  const keys = await Promise.all([generateIdentityKey(ALICE), generateIdentityKey(BOB)]);
  const packets = new openpgp.PacketList<openpgp.AnyPacket>();
  for (const key of keys) packets.push(...key.toPacketList());
  const oneBlock = openpgp.armor(openpgp.enums.armor.privateKey, packets.write()) as unknown as string;
  await expect(importPrivateKey(oneBlock, "", PASSPHRASE)).rejects.toThrow("more than one");
  await expect(importPrivateKey(keys.map((key) => key.armor()).join("\n"), "", PASSPHRASE)).rejects.toThrow("more than one");
  await expect(importPrivateKey(keys[0].armor(), "", PASSPHRASE)).resolves.toBeDefined();
});
