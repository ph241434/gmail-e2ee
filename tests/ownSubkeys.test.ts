// Saving a contact's key keeps every subkey its owner made, including ones no longer in use.
import { IDBFactory } from "fake-indexeddb";
import * as openpgp from "openpgp";
import { beforeEach, expect, test } from "vitest";
import { resolveRecipients } from "../src/contacts/recipients";
import { OPENPGP_CONFIG } from "../src/pgp/keys";
import { ContactStore } from "../src/storage/contactStorage";

const ALICE = { name: "Alice", email: "alice@example.test" };
let store: ContactStore;
beforeEach(() => { store = new ContactStore(new IDBFactory()); });

const subkeysOf = async (armoredKey: string) => (await openpgp.readKey({ armoredKey })).subkeys.map((subkey) => subkey.getFingerprint());

async function aliceKey(): Promise<openpgp.PrivateKey> {
  const { privateKey } = await openpgp.generateKey({
    userIDs: [ALICE], type: "ecc", curve: "curve25519Legacy", format: "object", config: OPENPGP_CONFIG,
    subkeys: [{}, { sign: true }, {}], date: new Date(Date.now() - 60_000)
  });
  return privateKey;
}

test("current, signing and revoked subkeys are all kept", async () => {
  const key = await aliceKey();
  const published = key.toPublic();
  const primary = key.keyPacket as Parameters<openpgp.Subkey["revoke"]>[0];
  published.subkeys[2] = await published.subkeys[2].revoke(primary);
  const contact = await store.create(ALICE.name, ALICE.email, published.armor());
  expect(await subkeysOf(contact.key.publicKeyArmored)).toEqual(key.subkeys.map((subkey) => subkey.getFingerprint()));
  const [, , revoked] = (await openpgp.readKey({ armoredKey: contact.key.publicKeyArmored })).subkeys;
  expect(revoked.revocationSignatures).toHaveLength(1);
});

test("a subkey the owner adds later arrives with the newer copy, and the contact stays ready", async () => {
  const key = await aliceKey();
  const created = await store.create(ALICE.name, ALICE.email, key.toPublic().armor());
  const contact = await store.setVerified(created.id, created.revision, created.key.fingerprint, true);
  const newer = await key.addSubkey({ type: "ecc", curve: "curve25519Legacy", config: OPENPGP_CONFIG } as never);
  const updated = await store.updateKey(contact.id, contact.revision, newer.toPublic().armor());
  expect(await subkeysOf(updated.key.publicKeyArmored)).toHaveLength(4);
  expect(updated.key.status).toBe("verified");
  expect((await resolveRecipients(store, [ALICE.email])).ready).toHaveLength(1);
});
