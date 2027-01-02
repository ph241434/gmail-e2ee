// The policy for replaced keys: a message signed only with one is refused, unless this browser
// recorded that exact message as verified while the key was still current.
import { IDBFactory } from "fake-indexeddb";
import * as openpgp from "openpgp";
import { beforeAll, beforeEach, describe, expect, test, vi } from "vitest";
import type { Contact } from "../src/contacts/contact";
import { readMessage, rememberSentMessage, type MessageHistory } from "../src/contacts/readMessage";
import { contactSigners, listTrustedSigners } from "../src/contacts/signers";
import { createIdentityVault, createTemporaryIdentity, rotateIdentityVault, type UnlockedIdentity } from "../src/pgp/identityVault";
import { generateIdentityKey, OPENPGP_CONFIG } from "../src/pgp/keys";
import { decryptMessage, encryptMessage, getMessageDigest } from "../src/pgp/message";
import { CONTACT_DATABASE_NAME, ContactStore, type VerifiedMessage } from "../src/storage/contactStorage";

const PASSPHRASE = "replaced key passphrase";
const ALICE = { name: "Alice", email: "alice@example.test" };
const ME = { name: "Pavel", email: "pavel@example.test" };

let factory: IDBFactory;
let store: ContactStore;
let me: UnlockedIdentity;
let oldKey: openpgp.PrivateKey;
let newKey: openpgp.PrivateKey;

beforeAll(async () => {
  [me, oldKey, newKey] = await Promise.all([createTemporaryIdentity(ME), generateIdentityKey(ALICE), generateIdentityKey(ALICE)]);
});
beforeEach(() => {
  factory = new IDBFactory();
  store = new ContactStore(factory);
});

const armorOf = (key: openpgp.Key) => key.toPublic().armor();
const revokedCopy = async (key: openpgp.PrivateKey) => (await openpgp.revokeKey({ key, format: "armored" })).publicKey;
const setVerified = (contact: Contact, verified: boolean) =>
  store.setVerified(contact.id, contact.revision, contact.key.fingerprint, verified);
const loadKey = (contact: Contact, armored: string) => store.updateKey(contact.id, contact.revision, armored);
const verifiedAlice = async () => setVerified(await store.create(ALICE.name, ALICE.email, armorOf(oldKey)), true);
const replaceKey = async (contact: Contact) => setVerified(await loadKey(contact, armorOf(newKey)), true);
const mail = (text: string, key = oldKey, reader = me) => encryptMessage(text, [reader.publicKey.key], key);

async function read(armored: string, { identity = me, history = store as MessageHistory, remember = true } = {}) {
  return readMessage({ armored, identity, signers: await listTrustedSigners(store, identity), history, remember });
}
const refused = (reading: Promise<unknown>) => expect(reading).rejects.toMatchObject({ reason: "replaced-key" });

async function stored(): Promise<VerifiedMessage[]> {
  return new Promise((resolve, reject) => {
    const request = factory.open(CONTACT_DATABASE_NAME);
    request.onerror = () => reject(request.error);
    request.onsuccess = () => {
      const all = request.result.transaction("verified-messages").objectStore("verified-messages").getAll();
      all.onsuccess = () => { request.result.close(); resolve(all.result); };
    };
  });
}

describe("a message signed only with a replaced key", () => {
  test("is refused when it is new, with a warning that says whose key it was and what to do", async () => {
    await replaceKey(await verifiedAlice());
    const reading = read(await mail("new, signed with the old key"));
    await refused(reading);
    const { message } = await reading.catch((error: Error) => error) as Error;
    expect(message).toMatch(/^Security warning:/);
    expect(message).toContain(`Alice <${ALICE.email}> has replaced`);
    expect(message).toContain("sent again, signed with their current key");
    expect(message).not.toContain("new, signed with the old key");
    // The current key is unaffected.
    await expect(read(await mail("signed with the new key", newKey))).resolves.toMatchObject({ current: true });
  });

  test("is refused even if it is dated before the replacement", async () => {
    const day = 24 * 60 * 60_000;
    const { privateKey: aged } = await openpgp.generateKey({
      userIDs: [ALICE], type: "ecc", curve: "curve25519Legacy", format: "object", date: new Date(Date.now() - 30 * day), config: OPENPGP_CONFIG
    });
    const signed = await openpgp.sign({
      message: await openpgp.createMessage({ text: "I was here all along" }), signingKeys: aged, date: new Date(Date.now() - 20 * day), format: "object"
    });
    const wrap = () => openpgp.encrypt({ message: signed, encryptionKeys: me.publicKey.key, config: OPENPGP_CONFIG });
    const contact = await setVerified(await store.create(ALICE.name, ALICE.email, armorOf(aged)), true);
    // The date itself is no obstacle: while the key is current, such a message is accepted.
    await expect(read(await wrap(), { remember: false })).resolves.toMatchObject({ text: "I was here all along" });
    const backdated = await wrap();
    await replaceKey(contact);
    await refused(read(backdated));
  });

  test("still opens if it was verified before the replacement, and is not shown as verified now", async () => {
    const contact = await verifiedAlice();
    const [seen, unseen] = [await mail("read in time"), await mail("never opened")];
    await expect(read(seen)).resolves.toMatchObject({ text: "read in time", current: true });
    await replaceKey(contact);

    const message = await read(seen);
    expect(message).toMatchObject({ text: "read in time", current: false });
    expect(message.signers).toMatchObject([{ ...ALICE, kind: "contact-previous" }]);
    expect(message.description).toContain("recorded this exact message before the key was replaced");
    // Gmail may wrap the lines differently; that does not make it another message.
    await expect(read(seen.replace(/\n/g, "\r\n"))).resolves.toMatchObject({ text: "read in time" });
    // One record vouches for one message, and opening it again extends nothing.
    await refused(read(unseen));
    await refused(read(await mail("read in time")));
    expect(await stored()).toHaveLength(1);
  });

  test("is refused when an old signature is wrapped in a new message", async () => {
    const contact = await verifiedAlice();
    const signed = await openpgp.sign({ message: await openpgp.createMessage({ text: "yes, do it" }), signingKeys: oldKey, format: "object" });
    const wrap = () => openpgp.encrypt({ message: signed, encryptionKeys: me.publicKey.key, config: OPENPGP_CONFIG });
    const [original, resent] = [await wrap(), await wrap()];
    await read(original);
    await replaceKey(contact);
    await expect(read(original)).resolves.toMatchObject({ text: "yes, do it" });
    await refused(read(resent));
  });

  test("is refused with the same warning if the replaced key was never verified", async () => {
    const contact = await store.create(ALICE.name, ALICE.email, armorOf(oldKey));
    const armored = await mail("never verified");
    await expect(read(armored)).rejects.toMatchObject({ reason: "unknown-signer" });
    await replaceKey(contact);
    await refused(read(armored));
  });

  test("is accepted if a current key signed it too, and credited to that key alone", async () => {
    await replaceKey(await verifiedAlice());
    for (const signingKeys of [[oldKey, newKey], [newKey, oldKey]]) {
      const both = await openpgp.encrypt({
        message: await openpgp.createMessage({ text: "signed twice" }), encryptionKeys: me.publicKey.key, signingKeys, config: OPENPGP_CONFIG
      });
      await expect(read(both)).resolves.toMatchObject({
        text: "signed twice", current: true, signerFingerprint: newKey.getFingerprint().toUpperCase()
      });
    }
  });
});

describe("a record of an earlier message", () => {
  test.each<[string, (contact: Contact) => Promise<unknown>]>([
    ["the key is revoked", async (contact) => loadKey(await replaceKey(contact), await revokedCopy(oldKey))],
    ["the verification had been withdrawn", async (contact) => replaceKey(await setVerified(contact, false))],
    ["the verification had been withdrawn and given again", async (contact) => {
      const withdrawn = await setVerified(contact, false);
      await new Promise((done) => setTimeout(done, 5));
      return replaceKey(await setVerified(withdrawn, true));
    }],
    ["the contact was deleted and added again", async (contact) => {
      await store.delete(contact.id, contact.revision);
      return replaceKey(await verifiedAlice());
    }]
  ])("no longer counts once %s", async (_label, change) => {
    const contact = await verifiedAlice();
    const armored = await mail("read in time");
    await read(armored);
    await change(contact);
    await refused(read(armored));
  });

  test("cannot be made after the key was replaced, withdrawn or revoked", async () => {
    let contact = await verifiedAlice();
    const armored = await mail("too late");
    // The signers as a slow window still remembers them.
    const signers = await listTrustedSigners(store, me);
    const [alice] = await contactSigners(contact);
    const record: VerifiedMessage = {
      digest: await getMessageDigest(armored), reader: me.publicKey.fingerprint,
      signerFingerprint: alice.fingerprint, contactId: contact.id, verifiedAt: alice.verifiedAt!
    };
    expect(await store.rememberVerifiedMessage({ ...record, verifiedAt: new Date(0).toISOString() })).toBe(false);
    expect(await store.rememberVerifiedMessage({ ...record, contactId: "" })).toBe(false);
    contact = await replaceKey(contact);
    await readMessage({ armored, identity: me, signers, history: store, remember: true });
    expect(await store.rememberVerifiedMessage(record)).toBe(false);
    expect(await stored()).toEqual([]);
    await refused(read(armored));

    const [now] = await contactSigners(contact);
    const newer = { ...record, signerFingerprint: now.fingerprint, verifiedAt: now.verifiedAt! };
    expect(await store.rememberVerifiedMessage(newer)).toBe(true);
    const withdrawn = await setVerified(contact, false);
    expect(await store.rememberVerifiedMessage(newer)).toBe(false);
    await loadKey(withdrawn, await revokedCopy(newKey));
    expect(await store.rememberVerifiedMessage(newer)).toBe(false);
  });

  test("holds no text, goes with its contact, and is not made for an identity that is not saved", async () => {
    const contact = await verifiedAlice();
    const armored = await mail("the secret text");
    await read(armored, { remember: false });
    expect(await stored()).toEqual([]);
    await read(armored);
    expect(await stored()).toEqual([{
      digest: await getMessageDigest(armored), reader: me.publicKey.fingerprint, signerFingerprint: contact.key.fingerprint,
      contactId: contact.id, verifiedAt: contact.key.verifiedAt
    }]);
    await store.delete(contact.id, contact.revision);
    expect(await stored()).toEqual([]);
  });

  test("never announces a change to the contacts, which would make open messages load forever", async () => {
    const contact = await verifiedAlice();
    const changed = vi.fn();
    const armored = await mail("quiet");
    await read(armored, { history: new ContactStore(factory, changed) });
    expect(await stored()).toMatchObject([{ contactId: contact.id }]);
    expect(changed).not.toHaveBeenCalled();
  });

  test("that cannot be read or written fails closed", async () => {
    const contact = await verifiedAlice();
    const armored = await mail("storage trouble");
    const broken: MessageHistory = {
      listReadable: () => store.listReadable(),
      rememberVerifiedMessage: async () => { throw new Error("full"); },
      isVerifiedMessage: async () => { throw new Error("broken"); },
      isRevoked: async () => { throw new Error("broken"); }
    };
    await expect(read(armored, { history: broken })).resolves.toMatchObject({ current: true });
    await read(armored);
    await replaceKey(contact);
    await refused(read(armored, { history: broken }));
  });

  test("serves only the identity that made it, including after that identity rotates", async () => {
    const { vault, identity } = await createIdentityVault(ME, PASSPHRASE);
    const other = await createTemporaryIdentity(ME);
    const contact = await verifiedAlice();
    const armored = await encryptMessage("to both", [identity.publicKey.key, other.publicKey.key], oldKey);
    await read(armored, { identity });
    await replaceKey(contact);
    await refused(read(armored, { identity: other }));
    const rotated = await rotateIdentityVault(vault, PASSPHRASE);
    await expect(read(armored, { identity: rotated.identity })).resolves.toMatchObject({ text: "to both", current: false });
  });
});

describe("a replaced key", () => {
  test("becomes current again only when the user loads and verifies it again", async () => {
    let contact = await replaceKey(await verifiedAlice());
    const armored = await mail("back to the old key");
    await refused(read(armored));
    contact = await loadKey(contact, armorOf(oldKey));
    expect(contact.key.status).toBe("changed");
    await expect(read(armored)).rejects.toMatchObject({ reason: "unknown-signer" });
    await setVerified(contact, true);
    await expect(read(armored)).resolves.toMatchObject({ current: true });
  });

  test("of the user's own opens what they wrote or read before, and nothing else", async () => {
    const { vault, identity } = await createIdentityVault(ME, PASSPHRASE);
    const [sent, opened, neither] = await Promise.all(["sent", "opened", "neither"].map((text) => encryptMessage(text, [], identity.privateKey)));
    await rememberSentMessage(store, sent, identity);
    await read(opened, { identity });
    const { identity: now } = await rotateIdentityVault(vault, PASSPHRASE);
    for (const [armored, text] of [[sent, "sent"], [opened, "opened"]]) {
      await expect(read(armored, { identity: now })).resolves.toMatchObject({ text, current: false });
    }
    await refused(read(neither, { identity: now }));
    await expect(read(neither, { identity: now })).rejects.toThrow("an earlier key of yours");
    await store.learnRevocation(await revokedCopy(now.retiredKeys[0]));
    await refused(read(sent, { identity: now }));
  });

  test("is not consulted for a signature that does not verify", async () => {
    const isKnown = vi.fn(async () => true);
    const impostor = await generateIdentityKey(ALICE);
    const forged = await mail("forged", impostor);
    await expect(decryptMessage(forged, me.privateKey, [newKey.toPublic()], { keys: [oldKey.toPublic()], isKnown })).rejects.toThrow();
    expect(isKnown).not.toHaveBeenCalled();
    // Without a policy, a replaced key is refused.
    await expect(decryptMessage(await mail("x"), me.privateKey, [newKey.toPublic()])).rejects.toMatchObject({ reason: "unknown-signer" });
  });
});

test("contacts saved by the previous version are kept, and their replaced keys have no history to rely on", async () => {
  const earlier = store;
  const contact = await replaceKey(await verifiedAlice());
  factory = new IDBFactory();
  await new Promise<void>((resolve, reject) => {
    const request = factory.open(CONTACT_DATABASE_NAME, 2);
    request.onerror = () => reject(request.error);
    request.onupgradeneeded = () => {
      const contacts = request.result.createObjectStore("contacts", { keyPath: "id" });
      contacts.createIndex("email", "email", { unique: true });
      contacts.createIndex("fingerprint", "key.fingerprint", { unique: true });
      contacts.put(contact);
      request.result.createObjectStore("revoked-keys").put({ recordedAt: new Date().toISOString() }, "A".repeat(40));
    };
    request.onsuccess = () => { request.result.close(); resolve(); };
  });
  store = new ContactStore(factory);
  expect(await store.list()).toEqual(await earlier.list());
  expect(await store.isRevoked("A".repeat(40))).toBe(true);
  await refused(read(await mail("read with the previous version")));
  await expect(read(await mail("new", newKey))).resolves.toMatchObject({ current: true });
});
