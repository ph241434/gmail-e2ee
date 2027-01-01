// A copy of someone's public key can be altered by anyone. OpenPGP.js, when it merges two copies,
// swaps in a subkey signature with a later date without checking it, so an altered copy could
// turn off a subkey: messages then went to an older one, or could not be encrypted at all.
import { IDBFactory } from "fake-indexeddb";
import * as openpgp from "openpgp";
import { beforeEach, describe, expect, test } from "vitest";
import type { Contact } from "../src/contacts/contact";
import { readMessage } from "../src/contacts/readMessage";
import { resolveRecipients } from "../src/contacts/recipients";
import { listTrustedSigners } from "../src/contacts/signers";
import { createTemporaryIdentity } from "../src/pgp/identityVault";
import { OPENPGP_CONFIG } from "../src/pgp/keys";
import { encryptMessage } from "../src/pgp/message";
import { ContactStore } from "../src/storage/contactStorage";

const ALICE = { name: "Alice", email: "alice@example.test" };
const daysAgo = (days: number) => new Date(Date.now() - days * 86_400_000);
let store: ContactStore;
beforeEach(() => { store = new ContactStore(new IDBFactory()); });

const armorOf = (key: openpgp.Key) => key.toPublic().armor();
const load = (contact: Contact, armored: string) => store.updateKey(contact.id, contact.revision, armored);
async function saveVerified(key: openpgp.Key): Promise<Contact> {
  const contact = await store.create(ALICE.name, ALICE.email, armorOf(key));
  return store.setVerified(contact.id, contact.revision, contact.key.fingerprint, true);
}

/** A key with `count` encryption subkeys, each newer than the last. */
async function aliceKey(count: number): Promise<openpgp.PrivateKey> {
  let { privateKey } = await openpgp.generateKey({
    userIDs: [ALICE], type: "ecc", curve: "curve25519Legacy", format: "object", date: daysAgo(30), config: OPENPGP_CONFIG
  });
  for (let index = 1; index < count; index += 1) {
    privateKey = await privateKey.addSubkey({ type: "ecc", curve: "curve25519Legacy", date: daysAgo(30 - index), config: OPENPGP_CONFIG } as never);
  }
  return privateKey;
}

const newestSubkey = (key: openpgp.Key) => key.subkeys.reduce((a, b) => a.getCreationTime() >= b.getCreationTime() ? a : b);

/** What anyone can do: write a later date into the signature that ties a subkey, by default the newest, to the key. */
async function alteredCopy(key: openpgp.PrivateKey, subkey = newestSubkey(key)): Promise<string> {
  const created = Math.floor(subkey.bindingSignatures[0].created!.getTime() / 1000);
  const bytes = (await openpgp.readKey({ armoredKey: armorOf(key) })).write();
  const find = (seconds: number) => [5, 0x82, seconds >>> 24, (seconds >>> 16) & 255, (seconds >>> 8) & 255, seconds & 255];
  const [from, to] = [find(created), find(created + 3600)];
  let last = -1;
  for (let at = 0; at + from.length <= bytes.length; at += 1) if (from.every((byte, index) => bytes[at + index] === byte)) last = at;
  expect(last).toBeGreaterThan(0);
  bytes.set(to, last);
  const altered = await openpgp.readKey({ binaryKey: bytes });
  const changed = altered.subkeys.find((candidate) => candidate.getFingerprint() === subkey.getFingerprint())!;
  await expect(changed.verify(new Date())).rejects.toThrow();
  return altered.armor();
}

/** The owner's public key with someone else's primary key as one more encryption subkey, properly signed by the owner. */
async function withForeignSubkey(owner: openpgp.PrivateKey, other: openpgp.PublicKey): Promise<Uint8Array> {
  // Parts of OpenPGP.js that its types leave out.
  type Sign = { sign(key: unknown, data: object, date: Date, detached: boolean, config: object): Promise<void> };
  const packet = new openpgp.PublicSubkeyPacket();
  await (packet as unknown as { read(bytes: Uint8Array): Promise<void> }).read(other.keyPacket.write() as Uint8Array);
  const binding = Object.assign(new openpgp.SignaturePacket(), {
    signatureType: openpgp.enums.signature.subkeyBinding, hashAlgorithm: openpgp.enums.hash.sha512,
    publicKeyAlgorithm: owner.keyPacket.algorithm, keyFlags: new Uint8Array([openpgp.enums.keyFlags.encryptCommunication])
  });
  await (binding as unknown as Sign).sign(owner.keyPacket, { key: owner.keyPacket, bind: packet }, new Date(), false, openpgp.config);
  const packets = owner.toPublic().toPacketList();
  packets.push(packet, binding);
  return packets.write();
}

/** The subkey a message to the contact would be encrypted to. */
async function encryptsTo(): Promise<string | undefined> {
  const { ready } = await resolveRecipients(store, [ALICE.email]);
  return ready.length ? (await ready[0].key.getEncryptionKey()).getKeyID().toHex() : undefined;
}

describe.each([[1, "the only encryption subkey"], [2, "the newer of two encryption subkeys"]])("with an altered signature on %i: %s", (count) => {
  test("the altered copy changes nothing about where messages go", async () => {
    const key = await aliceKey(count);
    const contact = await saveVerified(key);
    const wanted = newestSubkey(key).getKeyID().toHex();
    expect(await encryptsTo()).toBe(wanted);
    const after = await load(contact, await alteredCopy(key)).catch(() => undefined);
    expect(await encryptsTo()).toBe(wanted);
    if (after) expect(after.key.status).toBe("verified");
  });

  test("a contact that an earlier version saved with it works again once the correct copy is loaded", async () => {
    const key = await aliceKey(count);
    const contact = await saveVerified(key);
    const merged = await (await openpgp.readKey({ armoredKey: armorOf(key) })).update(await openpgp.readKey({ armoredKey: await alteredCopy(key) }));
    // As the earlier version wrote it.
    const damaged = { ...contact, revision: contact.revision + 1, key: { ...contact.key, publicKeyArmored: merged.armor() } };
    await (store as unknown as { write(id: string, revision: number, change: () => Contact): Promise<void> }).write(contact.id, contact.revision, () => damaged);
    const wanted = newestSubkey(key).getKeyID().toHex();
    expect(await encryptsTo()).not.toBe(wanted);
    const repaired = await load(damaged, armorOf(key));
    expect(repaired.key.status).toBe("verified");
    expect(await encryptsTo()).toBe(wanted);
  });
});

test("an altered copy cannot stop a contact's signing subkey from being recognised", async () => {
  let key = await aliceKey(1);
  key = await key.addSubkey({ sign: true, type: "ecc", curve: "ed25519Legacy", date: daysAgo(10), config: OPENPGP_CONFIG } as never);
  const me = await createTemporaryIdentity({ name: "Pavel", email: "pavel@example.test" });
  const contact = await saveVerified(key);
  const armored = await encryptMessage("from the subkey", [me.publicKey.key], key);
  const read = async () => readMessage({ armored, identity: me, signers: await listTrustedSigners(store, me), history: store, remember: false });
  await expect(read()).resolves.toMatchObject({ text: "from the subkey", current: true });
  await load(contact, await alteredCopy(key, newestSubkey(key))).catch(() => undefined);
  await expect(read()).resolves.toMatchObject({ text: "from the subkey", current: true });
});

test("a contact who adds someone else's public key to their own cannot make that person's mail unreadable", async () => {
  const [alice, me] = await Promise.all([aliceKey(1), createTemporaryIdentity({ name: "Pavel", email: "pavel@example.test" })]);
  await saveVerified(alice);
  // Aaron's contact comes first, and the signature is made by a key that both now list.
  const { privateKey: aaron } = await openpgp.generateKey({ userIDs: [{ name: "Aaron", email: "aaron@example.test" }], format: "object", config: OPENPGP_CONFIG });
  const both = await openpgp.readKey({ binaryKey: await withForeignSubkey(aaron, alice.toPublic()) });
  expect(both.getKeys(alice.getKeyID())).toHaveLength(1);
  const contact = await store.create("Aaron", "aaron@example.test", both.armor());
  await store.setVerified(contact.id, contact.revision, contact.key.fingerprint, true);

  const signers = await listTrustedSigners(store, me);
  expect(signers.filter(({ key }) => key.getKeys(alice.getKeyID()).length)).toHaveLength(2);
  const armored = await encryptMessage("from Alice", [me.publicKey.key], alice);
  const read = await readMessage({ armored, identity: me, signers, history: store, remember: false });
  expect(read).toMatchObject({ text: "from Alice", current: true, signerFingerprint: alice.getFingerprint().toUpperCase() });
});

test("a subkey someone else adds to a copy is never encrypted to", async () => {
  const key = await aliceKey(1);
  const contact = await saveVerified(key);
  const mallory = await aliceKey(2);
  const copy = await openpgp.readKey({ armoredKey: armorOf(key) });
  copy.subkeys.push(newestSubkey(mallory.toPublic()));
  const after = await load(contact, copy.armor()).catch(() => undefined);
  expect(await encryptsTo()).toBe(newestSubkey(key).getKeyID().toHex());
  if (after) expect((await openpgp.readKey({ armoredKey: after.key.publicKeyArmored })).subkeys).toHaveLength(1);
});

test("a real renewal by the owner still arrives, also when an altered copy came first", async () => {
  const key = await aliceKey(1);
  const contact = await saveVerified(key);
  const altered = await load(contact, await alteredCopy(key)).catch(() => contact);
  const renewed = await key.addSubkey({ type: "ecc", curve: "curve25519Legacy", config: OPENPGP_CONFIG } as never);
  const updated = await load(altered, armorOf(renewed));
  expect(updated.key.status).toBe("verified");
  expect(await encryptsTo()).toBe(newestSubkey(renewed).getKeyID().toHex());
});
