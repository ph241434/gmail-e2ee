// Two gaps in how a revocation was applied: it did not count for the user's own keys, and one
// dated slightly in the future, as from a computer whose clock is ahead, was not recorded.
import { IDBFactory } from "fake-indexeddb";
import * as openpgp from "openpgp";
import { beforeAll, beforeEach, describe, expect, test } from "vitest";
import { readMessage } from "../src/contacts/readMessage";
import { assertRecipientsUnchanged, resolveRecipients } from "../src/contacts/recipients";
import { listTrustedSigners } from "../src/contacts/signers";
import { createIdentityVault, createTemporaryIdentity, rotateIdentityVault, type UnlockedIdentity } from "../src/pgp/identityVault";
import { generateIdentityKey } from "../src/pgp/keys";
import { encryptMessage } from "../src/pgp/message";
import { ContactStore } from "../src/storage/contactStorage";

const ME = { name: "Pavel", email: "pavel@example.test" };
const ALICE = { name: "Alice", email: "alice@example.test" };
const PASSPHRASE = "own revocation passphrase";
const armorOf = (key: openpgp.Key) => key.toPublic().armor();
const inTenMinutes = () => new Date(Date.now() + 10 * 60_000);

let store: ContactStore;
let alice: openpgp.PrivateKey;
beforeAll(async () => { alice = await generateIdentityKey(ALICE); });
beforeEach(() => { store = new ContactStore(new IDBFactory()); });

async function verifiedAlice() {
  const contact = await store.create(ALICE.name, ALICE.email, armorOf(alice));
  return store.setVerified(contact.id, contact.revision, contact.key.fingerprint, true);
}

describe("a revocation of the user's own key", () => {
  let me: UnlockedIdentity;
  beforeEach(async () => { me = await createTemporaryIdentity(ME); });
  const read = async (armored: string, identity = me) =>
    readMessage({ armored, identity, signers: await listTrustedSigners(store, identity), history: store, remember: true });
  const revoke = async (key: openpgp.PrivateKey) =>
    store.learnRevocation((await openpgp.revokeKey({ key, format: "armored" })).publicKey);

  test("ends trust in what it signed, and says so, but other mail still opens", async () => {
    await verifiedAlice();
    const [mine, hers] = [await encryptMessage("signed by me", [], me.privateKey), await encryptMessage("from Alice", [me.publicKey.key], alice)];
    await expect(read(mine)).resolves.toMatchObject({ text: "signed by me", current: true });
    await revoke(me.privateKey);
    // Also a message that is on record from before: nobody can tell when the key was taken.
    const error = await read(mine).catch((reason: Error) => reason) as Error;
    expect(error).toMatchObject({ reason: "outdated-key" });
    expect(error.message).toContain("a key of yours that was revoked");
    expect(error.message).not.toContain("signed by me");
    await expect(read(hers)).resolves.toMatchObject({ text: "from Alice", current: true });
  });

  test("stops new messages until the key is rotated", async () => {
    const created = await createIdentityVault(ME, PASSPHRASE);
    await verifiedAlice();
    const own = created.identity.publicKey;
    const { ready } = await resolveRecipients(store, [ME.email, ALICE.email], own);
    await revoke(created.identity.privateKey);
    await expect(resolveRecipients(store, [ALICE.email], own)).rejects.toThrow("Your own key was revoked. Rotate it");
    await expect(assertRecipientsUnchanged(store, ready)).rejects.toThrow("changed during encryption");
    const { identity } = await rotateIdentityVault(created.vault, PASSPHRASE);
    await expect(resolveRecipients(store, [ME.email, ALICE.email], identity.publicKey)).resolves.toMatchObject({ problems: [] });
    await expect(read(await encryptMessage("with the new key", [], identity.privateKey), identity)).resolves.toMatchObject({ current: true });
  });
});

describe("a revocation dated in the future", () => {
  // Only the reasons that leave earlier signatures standing were ever judged by their date.
  const retired = { flag: openpgp.enums.reasonForRevocation.keyRetired };
  const revokedLater = async () =>
    (await openpgp.revokeKey({ key: alice, reasonForRevocation: retired, date: inTenMinutes(), format: "object" })).publicKey;

  test("counts at once for a saved contact, and is remembered", async () => {
    const contact = await verifiedAlice();
    const updated = await store.updateKey(contact.id, contact.revision, armorOf(await revokedLater()));
    expect(updated.key).toMatchObject({ status: "revoked", verifiedAt: null });
    expect(await store.isRevoked(contact.key.fingerprint)).toBe(true);
    expect((await resolveRecipients(store, [ALICE.email])).problems).toEqual([{ email: ALICE.email, reason: "key-revoked" }]);
  });

  test("counts as a separate certificate, and for a key that is not saved", async () => {
    const contact = await verifiedAlice();
    const revoked = await revokedLater();
    const certificate = await (revoked as unknown as { getRevocationCertificate(date: Date): Promise<string> })
      .getRevocationCertificate(new Date(Date.now() + 20 * 60_000));
    expect((await store.updateKey(contact.id, contact.revision, certificate)).key.status).toBe("revoked");

    const empty = new ContactStore(new IDBFactory());
    await expect(empty.create(ALICE.name, ALICE.email, armorOf(revoked))).rejects.toThrow("revoked");
    await expect(empty.create(ALICE.name, ALICE.email, armorOf(alice))).rejects.toThrow("revoked");
  });
});
