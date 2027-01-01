// A signature counts as valid if its key was valid on the date written in it, and whoever holds
// the key chooses that date. So a key that has expired, or a subkey its owner has stopped using,
// must not vouch for a new message either: the same rule as for replaced keys.
import { IDBFactory } from "fake-indexeddb";
import * as openpgp from "openpgp";
import { afterEach, beforeEach, describe, expect, test, vi } from "vitest";
import type { Contact } from "../src/contacts/contact";
import { readMessage, rememberSentMessage } from "../src/contacts/readMessage";
import { listTrustedSigners, type TrustedSigner } from "../src/contacts/signers";
import { importPrivateKey } from "../src/pgp/identityBackup";
import { createTemporaryIdentity, rotateIdentityVault, type UnlockedIdentity } from "../src/pgp/identityVault";
import { generateIdentityKey, OPENPGP_CONFIG } from "../src/pgp/keys";
import { encryptMessage } from "../src/pgp/message";
import { ContactStore } from "../src/storage/contactStorage";

const DAY = 86_400_000;
const PASSPHRASE = "outdated key passphrase";
const ALICE = { name: "Alice", email: "alice@example.test" };
const ME = { name: "Pavel", email: "pavel@example.test" };
const { keySuperseded, keyRetired, keyCompromised } = openpgp.enums.reasonForRevocation;

let store: ContactStore;
let me: UnlockedIdentity;
beforeEach(async () => {
  store = new ContactStore(new IDBFactory());
  me = await createTemporaryIdentity(ME);
});
afterEach(() => { vi.useRealTimers(); });

const daysAgo = (days: number) => new Date(Date.now() - days * DAY);
const armorOf = (key: openpgp.Key) => key.toPublic().armor();
const verify = (contact: Contact) => store.setVerified(contact.id, contact.revision, contact.key.fingerprint, true);
const saveVerified = async (key: openpgp.Key) => verify(await store.create(ALICE.name, ALICE.email, armorOf(key)));
const load = (contact: Contact, key: openpgp.Key) => store.updateKey(contact.id, contact.revision, armorOf(key));

function passDays(days: number): void {
  const later = Date.now() + days * DAY;
  vi.useFakeTimers({ toFake: ["Date"] });
  vi.setSystemTime(later);
}

/** A new message, whatever `date` its signature claims. */
async function write(text: string, signingKeys: openpgp.PrivateKey | openpgp.PrivateKey[], date?: Date, reader = me): Promise<string> {
  const message = await openpgp.sign({ message: await openpgp.createMessage({ text }), signingKeys, date, format: "object", config: OPENPGP_CONFIG });
  return openpgp.encrypt({ message, encryptionKeys: reader.publicKey.key, config: OPENPGP_CONFIG });
}

const read = async (armored: string, { identity = me, signers = undefined as TrustedSigner[] | undefined } = {}) =>
  readMessage({ armored, identity, signers: signers ?? await listTrustedSigners(store, identity), history: store, remember: true });
const refused = (reading: Promise<unknown>) => expect(reading).rejects.toMatchObject({ reason: "outdated-key" });

const expiringKey = async (user = ALICE) =>
  (await openpgp.generateKey({ userIDs: [user], date: daysAgo(30), keyExpirationTime: 31 * 86_400, format: "object", config: OPENPGP_CONFIG })).privateKey;

/** A key as other OpenPGP programs make them, which signs with a subkey. */
const keyWithSubkeys = async (signingSubkey: { keyExpirationTime?: number } = {}) => (await openpgp.generateKey({
  userIDs: [ALICE], date: daysAgo(30), subkeys: [{ sign: true, ...signingSubkey }, {}], format: "object", config: OPENPGP_CONFIG
})).privateKey;

/** The same key after its owner replaced both subkeys, or only the one that signs. */
async function withNewSubkeys(key: openpgp.PrivateKey, reason: openpgp.enums.reasonForRevocation, onlySigning = false): Promise<openpgp.PrivateKey> {
  const config = { ...openpgp.config, ...OPENPGP_CONFIG } as openpgp.Config;
  let updated = await openpgp.readPrivateKey({ binaryKey: key.write(), config: OPENPGP_CONFIG });
  for (const [index, subkey] of updated.subkeys.slice(0, onlySigning ? 1 : 2).entries()) {
    const old = subkey as unknown as { revoke(primary: unknown, reason: object, date: Date, config: openpgp.Config): Promise<openpgp.Subkey> };
    updated.subkeys[index] = await old.revoke(updated.keyPacket, { flag: reason }, new Date(), config);
  }
  for (const sign of onlySigning ? [true] : [true, false]) updated = await updated.addSubkey({ sign, config: OPENPGP_CONFIG });
  return updated;
}

/** Each case: a verified contact whose key stops being valid, and who then holds the old one. */
const outdated: [string, () => Promise<{ old: openpgp.PrivateKey; stop: (contact: Contact) => Promise<unknown> }>][] = [
  ["the key has expired", async () => ({ old: await expiringKey(), stop: async () => passDays(3) })],
  ["the signing subkey has expired", async () => ({
    old: await keyWithSubkeys({ keyExpirationTime: 31 * 86_400 }), stop: async () => passDays(3)
  })],
  ...([
    ["both subkeys were superseded", keySuperseded, false], ["both subkeys were retired", keyRetired, false],
    ["only the signing subkey was superseded", keySuperseded, true]
  ] as const).map(([what, reason, onlySigning]) =>
    [what, async () => {
      const old = await keyWithSubkeys();
      return { old, stop: async (contact: Contact) => load(contact, await withNewSubkeys(old, reason, onlySigning)) };
    }] as (typeof outdated)[number])
];

describe.each(outdated)("once %s", (_label, prepare) => {
  test("a new message is refused, whatever its date", async () => {
    const { old, stop } = await prepare();
    await stop(await saveVerified(old));
    const forged = await write("pay the thief", old, daysAgo(10));
    const reading = read(forged);
    await refused(reading);
    const { message } = await reading.catch((error: Error) => error) as Error;
    expect(message).toMatch(/^Security warning:/);
    expect(message).toContain(`Alice <${ALICE.email}>`);
    expect(message).toContain("no longer valid");
    expect(message).not.toContain("pay the thief");
    // Trying again does not help: a refused message leaves no record behind.
    await refused(read(forged));
  });

  test("a message that was read before still opens, but not as verified now", async () => {
    const { old, stop } = await prepare();
    const contact = await saveVerified(old);
    const [seen, unseen] = [await write("read in time", old, daysAgo(1)), await write("never opened", old, daysAgo(1))];
    await expect(read(seen)).resolves.toMatchObject({ text: "read in time", current: true });
    await stop(contact);
    const message = await read(seen);
    expect(message).toMatchObject({ text: "read in time", current: false, signers: [{ ...ALICE, kind: "contact" }] });
    expect(message.description).toBe(
      `Signed by Alice <${ALICE.email}> with a key that is no longer valid. This browser recorded this exact message while it still was.`);
    await refused(read(unseen));
    // The record is worth no more than the verification it was made under.
    const { contacts: [now] } = await store.listReadable();
    await store.setVerified(now.id, now.revision, now.key.fingerprint, false);
    await expect(read(seen)).rejects.toMatchObject({ reason: "unknown-signer" });
  });
});

test("a message signed with the new subkey, or with both, is verified as before", async () => {
  const old = await keyWithSubkeys();
  const updated = await withNewSubkeys(old, keySuperseded);
  await load(await saveVerified(old), updated);
  const expected = { current: true, description: `Signed by Alice <${ALICE.email}> (verified contact).` };
  await expect(read(await write("from the new subkey", updated))).resolves.toMatchObject({ text: "from the new subkey", ...expected });
  // The outdated signature neither helps nor harms next to one by another contact's valid key.
  const { privateKey: bob } = await openpgp.generateKey({
    userIDs: [{ name: "Bob", email: "bob@example.test" }], date: daysAgo(30), format: "object", config: OPENPGP_CONFIG
  });
  await verify(await store.create("Bob", "bob@example.test", armorOf(bob)));
  for (const keys of [[old, bob], [bob, old]]) {
    await expect(read(await write("signed twice", keys, daysAgo(10)))).resolves.toMatchObject({
      current: true, signers: [{ email: "bob@example.test" }]
    });
  }
});

test("a compromised subkey is refused even for messages read before", async () => {
  const old = await keyWithSubkeys();
  const contact = await saveVerified(old);
  const seen = await write("read in time", old);
  await read(seen);
  await load(contact, await withNewSubkeys(old, keyCompromised));
  for (const armored of [seen, await write("new", old, daysAgo(10))]) {
    await expect(read(armored)).rejects.toMatchObject({ reason: "bad-signature" });
  }
});

test("a record ends with the verification it was made under, even if the same key is verified again", async () => {
  const old = await keyWithSubkeys();
  const contact = await saveVerified(old);
  const seen = await write("read in time", old, daysAgo(1));
  await read(seen);
  const updated = await load(contact, await withNewSubkeys(old, keySuperseded));
  await expect(read(seen)).resolves.toMatchObject({ current: false });
  // The contacts as a slow window still remembers them.
  const signers = await listTrustedSigners(store, me);
  const withdrawn = await store.setVerified(updated.id, updated.revision, updated.key.fingerprint, false);
  await refused(read(seen, { signers }));
  await new Promise((done) => setTimeout(done, 5));
  await verify(withdrawn);
  await refused(read(seen));
});

test("mail from an expired key opens again once its owner extends the key and the user loads the update", async () => {
  const old = await expiringKey();
  const contact = await saveVerified(old);
  const armored = await write("not opened in time", old);
  passDays(3);
  await refused(read(armored));
  const extended = await openpgp.reformatKey({
    privateKey: old, userIDs: [ALICE], date: new Date(), keyExpirationTime: 90 * 86_400, format: "object", config: OPENPGP_CONFIG
  });
  await load(contact, extended.privateKey);
  await expect(read(armored)).resolves.toMatchObject({ text: "not opened in time", current: true });
});

test("the record made while a key was valid survives its later replacement", async () => {
  const old = await expiringKey();
  const contact = await saveVerified(old);
  const seen = await write("read in time", old);
  await read(seen);
  passDays(3);
  await expect(read(seen)).resolves.toMatchObject({ current: false });
  await verify(await load(contact, await generateIdentityKey(ALICE)));
  await expect(read(seen)).resolves.toMatchObject({ text: "read in time", current: false, signers: [{ kind: "contact-previous" }] });
});

test("the user's own expired key opens what they sent or read before, and nothing else", async () => {
  const { vault, identity } = await importPrivateKey((await expiringKey(ME)).armor(), "", PASSPHRASE);
  const [sent, neither] = await Promise.all(["sent", "neither"].map((text) => encryptMessage(text, [], identity.privateKey)));
  await rememberSentMessage(store, sent, identity);
  const alice = await generateIdentityKey(ALICE);
  await saveVerified(alice);
  const fromAlice = await write("from Alice", alice, undefined, identity);
  passDays(3);
  const message = await read(sent, { identity });
  expect(message).toMatchObject({ text: "sent", current: false });
  expect(message.description).toMatch(/^Signed by you with a key that is no longer valid\./);
  await refused(read(neither, { identity }));
  await expect(read(neither, { identity })).rejects.toThrow("a key of yours");
  // Mail from others does not depend on the reader's own key still being valid.
  await expect(read(fromAlice, { identity })).resolves.toMatchObject({ current: true });
  const { identity: rotated } = await rotateIdentityVault(vault, PASSPHRASE);
  await expect(read(sent, { identity: rotated })).resolves.toMatchObject({ text: "sent", current: false });
});

test("a key loaded for this session only follows the same rule, and leaves no record", async () => {
  const old = await keyWithSubkeys();
  const updated = (await withNewSubkeys(old, keySuperseded)).toPublic();
  const signers: TrustedSigner[] = [{ key: updated, fingerprint: updated.getFingerprint().toUpperCase(), name: "", email: "", kind: "session" }];
  const reading = read(await write("new", old, daysAgo(10)), { signers });
  await refused(reading);
  await expect(reading).rejects.toThrow("a key of this sender");
});
