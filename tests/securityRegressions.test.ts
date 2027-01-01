// Regressions from the December 2026 security review. All failed before the fixes, except the
// forged-revocation test, which guards behaviour that was already correct.
import { IDBFactory } from "fake-indexeddb";
import * as openpgp from "openpgp";
import { afterEach, describe, expect, test, vi } from "vitest";
import { AUTO_LOCK_MINUTES } from "../extension/constants";
import { expireUnlockedIdentity, loadUnlockedIdentity, saveUnlockedIdentity, type SessionArea } from "../extension/session";
import type { Contact } from "../src/contacts/contact";
import { readMessage } from "../src/contacts/readMessage";
import { assertRecipientsUnchanged, parseAddressList, resolveRecipients } from "../src/contacts/recipients";
import { contactSigners, describeSigner, listTrustedSigners } from "../src/contacts/signers";
import { createIdentityBackup, importPrivateKey, MAX_BACKUP_LENGTH, restoreIdentityBackup } from "../src/pgp/identityBackup";
import {
  createIdentityVault,
  createTemporaryIdentity,
  getDecryptionKeys,
  IDENTITY_VAULT_MAX_RETIRED_KEYS,
  RetiredKeyLimitError,
  rotateIdentityVault,
  sealIdentity,
  unlockIdentityVault
} from "../src/pgp/identityVault";
import { generateIdentityKey, OPENPGP_CONFIG } from "../src/pgp/keys";
import { decryptMessage, encryptMessage } from "../src/pgp/message";
import { CONTACT_DATABASE_NAME, ContactStore } from "../src/storage/contactStorage";
import { version1Backup } from "./version1Backup";

const PASSPHRASE = "regression test passphrase";
const NO_CONTACTS = { contacts: [], revoked: [] };
const ALICE = { name: "Alice", email: "alice@example.test" };
const BOB = { name: "Bob", email: "bob@example.test" };

const newStore = () => new ContactStore(new IDBFactory());
const setVerified = (store: ContactStore, contact: Contact, verified: boolean) =>
  store.setVerified(contact.id, contact.revision, contact.key.fingerprint, verified);
const updateKey = (store: ContactStore, contact: Contact, key: openpgp.PrivateKey) =>
  store.updateKey(contact.id, contact.revision, key.toPublic().armor());
const signerKeys = async (contact: Contact) => (await contactSigners(contact)).map((signer) => signer.key);

async function verifiedContact(store: ContactStore, user: typeof ALICE, key: openpgp.PrivateKey): Promise<Contact> {
  return setVerified(store, await store.create(user.name, user.email, key.toPublic().armor()), true);
}

async function expiringKey(user: { name?: string; email: string }): Promise<openpgp.PrivateKey> {
  return (await openpgp.generateKey({ userIDs: [user], keyExpirationTime: 86_400, format: "object" })).privateKey;
}

function afterExpiry(): void {
  vi.useFakeTimers({ toFake: ["Date"] });
  vi.setSystemTime(Date.now() + 3 * 86_400_000);
}

afterEach(() => { vi.useRealTimers(); });

describe("expired keys", () => {
  test("an expired identity still opens, reads old mail, restores and rotates, but cannot send", async () => {
    const imported = await importPrivateKey((await expiringKey(ALICE)).armor(), "", PASSPHRASE);
    const backup = await createIdentityBackup(imported.vault, PASSPHRASE, NO_CONTACTS);
    const own = imported.identity.publicKey.key;
    const mail = await encryptMessage("before expiry", [own], imported.identity.privateKey);
    afterExpiry();

    const unlocked = await unlockIdentityVault(imported.vault, PASSPHRASE);
    expect(unlocked.publicKey.validity).toBe("expired");
    // It decrypts as before. Who signed is another matter: an expired key, also the user's own,
    // vouches only for a message on record (see outdatedKeys.test.ts).
    const onRecord = { keys: [], isKnown: async () => true };
    await expect(decryptMessage(mail, unlocked.privateKey, [own], onRecord)).resolves.toMatchObject({ text: "before expiry" });
    await expect(decryptMessage(mail, unlocked.privateKey, [own])).rejects.toMatchObject({ reason: "outdated-key" });
    await expect(encryptMessage("after expiry", [own], unlocked.privateKey)).rejects.toThrow("expired");
    expect((await restoreIdentityBackup(backup, PASSPHRASE)).identity.publicKey.validity).toBe("expired");

    const rotated = await rotateIdentityVault(imported.vault, PASSPHRASE);
    expect(rotated.identity.publicKey.validity).toBe("valid");
    await expect(decryptMessage(mail, getDecryptionKeys(rotated.identity), [own], onRecord)).resolves.toMatchObject({ text: "before expiry" });
  });

  test("one expired contact blocks nobody else, and can be replaced or deleted", async () => {
    const store = newStore();
    const [carolKey, bob, replacement, me] = await Promise.all([
      expiringKey(ALICE), generateIdentityKey(BOB), generateIdentityKey(ALICE), createTemporaryIdentity(BOB)
    ]);
    const [old, fromBob] = await Promise.all([carolKey, bob].map((key) => encryptMessage("signed while valid", [me.publicKey.key], key)));
    await verifiedContact(store, BOB, bob);
    let contact = await verifiedContact(store, ALICE, carolKey);
    afterExpiry();

    expect(await store.list()).toHaveLength(2);
    const signers = await listTrustedSigners(store, me);
    const keys = signers.map((signer) => signer.key);
    await expect(decryptMessage(fromBob, me.privateKey, keys)).resolves.toMatchObject({ text: "signed while valid" });
    // The expired contact's own mail is still recognised, and opens if it is on record.
    await expect(decryptMessage(old, me.privateKey, keys, { keys: [], isKnown: async () => true })).resolves.toMatchObject({ current: false });
    await expect(decryptMessage(old, me.privateKey, keys)).rejects.toMatchObject({ reason: "outdated-key" });
    const { ready, problems } = await resolveRecipients(store, [BOB.email, ALICE.email]);
    expect(ready.map((recipient) => recipient.email)).toEqual([BOB.email]);
    expect(problems).toEqual([{ email: ALICE.email, reason: "key-expired" }]);

    contact = await setVerified(store, contact, false);
    await expect(setVerified(store, contact, true)).rejects.toThrow("expired");
    contact = await updateKey(store, contact, replacement);
    expect(contact.key.status).toBe("changed");
    await store.delete(contact.id, contact.revision);
    expect(await store.list()).toHaveLength(1);
  });
});

describe("mail signed with an expired key", () => {
  test("is refused, unless this browser read it before the key expired", async () => {
    const store = newStore();
    const [alice, me] = await Promise.all([expiringKey(ALICE), createTemporaryIdentity(BOB)]);
    await verifiedContact(store, ALICE, alice);
    const [seen, unseen] = await Promise.all(["seen", "unseen"].map((text) => encryptMessage(text, [me.publicKey.key], alice)));
    const read = async (armored: string) => readMessage({
      armored, identity: me, signers: await listTrustedSigners(store, me), history: store, remember: true
    });
    expect(await read(seen)).toMatchObject({ text: "seen", current: true });
    afterExpiry();
    expect(await read(seen)).toMatchObject({ text: "seen", current: false });
    // Trying again does not put it on record.
    for (let times = 0; times < 2; times += 1) {
      await expect(read(unseen)).rejects.toMatchObject({ reason: "outdated-key" });
    }
  });
});

describe("damaged contacts", () => {
  test("a damaged contact is set apart, vouches for nobody, and can be deleted", async () => {
    const factory = new IDBFactory();
    const store = new ContactStore(factory);
    const [alice, bob, me] = await Promise.all([generateIdentityKey(ALICE), generateIdentityKey(BOB), createTemporaryIdentity(BOB)]);
    const good = await verifiedContact(store, BOB, bob);
    const bad = await verifiedContact(store, ALICE, alice);
    await new Promise<void>((resolve, reject) => {
      const request = factory.open(CONTACT_DATABASE_NAME);
      request.onerror = () => reject(request.error);
      request.onsuccess = () => {
        const transaction = request.result.transaction("contacts", "readwrite");
        transaction.objectStore("contacts").put({ ...bad, key: { ...bad.key, publicKeyArmored: "damaged" } });
        transaction.oncomplete = () => { request.result.close(); resolve(); };
      };
    });

    expect(await store.listReadable()).toEqual({ contacts: [good], damaged: [{ id: bad.id, label: ALICE.email }] });
    const signers = await listTrustedSigners(store, me);
    expect(signers.map((signer) => signer.fingerprint)).not.toContain(bad.key.fingerprint);
    expect((await resolveRecipients(store, [ALICE.email])).problems).toEqual([{ email: ALICE.email, reason: "unreadable" }]);
    await expect(store.deleteDamaged(good.id)).rejects.toThrow();
    await store.deleteDamaged(bad.id);
    expect(await store.list()).toEqual([good]);
  });
});

describe("contact trust", () => {
  test("a contact's revocation is recorded, ends all use of the key, and cannot be undone by an older copy", async () => {
    const store = newStore();
    const [alice, me] = await Promise.all([generateIdentityKey(ALICE), createTemporaryIdentity(BOB)]);
    const mail = await encryptMessage("who sent this?", [me.publicKey.key], alice);
    let contact = await verifiedContact(store, ALICE, alice);
    const { publicKey: revoked } = await openpgp.revokeKey({ key: alice, format: "armored" });

    contact = await store.updateKey(contact.id, contact.revision, revoked);
    expect(contact.key).toMatchObject({ status: "revoked", verifiedAt: null });
    expect(await signerKeys(contact)).toEqual([]);
    await expect(decryptMessage(mail, me.privateKey, await signerKeys(contact))).rejects.toThrow();
    expect((await resolveRecipients(store, [ALICE.email])).problems).toEqual([{ email: ALICE.email, reason: "key-revoked" }]);

    contact = await updateKey(store, contact, alice);
    expect(contact.key.status).toBe("revoked");
    await expect(setVerified(store, contact, true)).rejects.toThrow("revoked");
    expect((await updateKey(store, contact, await generateIdentityKey(ALICE))).key.status).toBe("changed");
  });

  test("a revocation for a key the contact has already replaced stops it vouching for older mail", async () => {
    const store = newStore();
    const [first, second] = await Promise.all([generateIdentityKey(ALICE), generateIdentityKey(ALICE)]);
    let contact = await setVerified(store, await updateKey(store, await verifiedContact(store, ALICE, first), second), true);
    expect(await contactSigners(contact)).toHaveLength(2);
    const { publicKey: revoked } = await openpgp.revokeKey({ key: first, format: "armored" });

    contact = await store.updateKey(contact.id, contact.revision, revoked);
    expect(contact.key.status).toBe("verified");
    expect((await contactSigners(contact)).map((signer) => signer.kind)).toEqual(["contact"]);

    // An older copy without the revocation cannot make it the current key again.
    contact = await updateKey(store, contact, first);
    expect(contact.key.fingerprint).toBe(second.getFingerprint().toUpperCase());
  });

  test("a forged revocation changes nothing", async () => {
    const store = newStore();
    const [alice, mallory] = await Promise.all([generateIdentityKey(ALICE), generateIdentityKey(ALICE)]);
    const contact = await verifiedContact(store, ALICE, alice);
    const { publicKey } = await openpgp.revokeKey({ key: mallory, format: "object" });
    const forged = await openpgp.readKey({ armoredKey: alice.toPublic().armor(), config: OPENPGP_CONFIG });
    forged.revocationSignatures.push(...publicKey.revocationSignatures);

    const updated = await store.updateKey(contact.id, contact.revision, forged.armor());
    expect(updated.key.status).toBe("verified");
    expect(await store.isRevoked(contact.key.fingerprint)).toBe(false);
    expect((await signerKeys((await store.list())[0])).map((key) => key.getFingerprint())).toEqual([alice.getFingerprint()]);
  });

  test("a withdrawn verification does not return when the key is replaced again", async () => {
    const store = newStore();
    const [a, b, c, me] = await Promise.all([ALICE, ALICE, ALICE, BOB].map((user) => generateIdentityKey(user)));
    const mail = await encryptMessage("signed by A", [me.toPublic()], a);
    let contact = await updateKey(store, await verifiedContact(store, ALICE, a), b);
    contact = await setVerified(store, await updateKey(store, contact, a), true);
    contact = await setVerified(store, contact, false);
    await expect(decryptMessage(mail, me, await signerKeys(contact))).rejects.toThrow();
    contact = await updateKey(store, contact, c);
    await expect(decryptMessage(mail, me, await signerKeys(contact))).rejects.toThrow();
  });

  test("editing a contact's address never re-attributes mail signed by an earlier key", async () => {
    const store = newStore();
    const [alice, next] = await Promise.all([generateIdentityKey(ALICE), generateIdentityKey(ALICE)]);
    const both = await openpgp.reformatKey({ privateKey: next, userIDs: [ALICE, BOB], format: "object" });
    let contact = await updateKey(store, await verifiedContact(store, ALICE, alice), both.privateKey);
    contact = await store.updateDetails(contact.id, contact.revision, BOB.name, BOB.email);
    expect(await contactSigners(contact)).toMatchObject([{ ...ALICE, kind: "contact-previous" }]);

    // Records saved before the address was kept fall back to the key's own user ID.
    const legacy = { ...contact, key: { ...contact.key, changes: contact.key.changes.map(({ previousName: _n, previousEmail: _e, ...change }) => change) } };
    const [signer] = await contactSigners(legacy);
    expect(describeSigner(signer)).toContain(ALICE.email);
    expect(describeSigner(signer)).not.toContain(BOB.email);
  });
});

describe("recipients", () => {
  test("a verification withdrawn during encryption stops the message", async () => {
    const store = newStore();
    const [alice, bob] = await Promise.all([generateIdentityKey(ALICE), generateIdentityKey(BOB)]);
    const contact = await verifiedContact(store, ALICE, alice);
    await verifiedContact(store, BOB, bob);
    const { ready } = await resolveRecipients(store, [ALICE.email, BOB.email]);
    await expect(assertRecipientsUnchanged(store, ready)).resolves.toBeUndefined();
    await setVerified(store, contact, false);
    await expect(assertRecipientsUnchanged(store, ready)).rejects.toThrow("changed during encryption");
  });

  test("a missing separator is refused instead of dropping a recipient", () => {
    expect(() => parseAddressList("Alice <alice@example.test> Bob <bob@example.test>")).toThrow("not a valid email");
    expect(() => parseAddressList("alice@example.test Bob <bob@example.test>")).toThrow("not a valid email");
    expect(parseAddressList("Alice <alice@example.test>; \"Bob B.\" <bob@example.test>, <carol@example.test>"))
      .toEqual(["alice@example.test", "bob@example.test", "carol@example.test"]);
  });
});

describe("vault and backup", () => {
  test("rotation past the retired-key limit needs agreement before it drops a key", async () => {
    const identity = await createTemporaryIdentity(ALICE);
    identity.retiredKeys = await Promise.all(
      Array.from({ length: IDENTITY_VAULT_MAX_RETIRED_KEYS }, () => generateIdentityKey(ALICE)));
    const vault = await sealIdentity(identity, PASSPHRASE);
    const before = getDecryptionKeys(identity).map((key) => key.getFingerprint());
    await expect(rotateIdentityVault(vault, PASSPHRASE)).rejects.toBeInstanceOf(RetiredKeyLimitError);
    const rotated = await rotateIdentityVault(vault, PASSPHRASE, { dropOldestRetiredKey: true });
    // Only the oldest is gone; every other key, the one just replaced included, is still there in order.
    expect(rotated.identity.retiredKeys.map((key) => key.getFingerprint())).toEqual(before.slice(0, IDENTITY_VAULT_MAX_RETIRED_KEYS));
  });

  test("a backup with a private key in its public-key field is refused", async () => {
    const { vault, identity } = await createIdentityVault(ALICE, PASSPHRASE);
    const backup = JSON.parse(version1Backup(vault));
    backup.vault.publicKeyArmored = identity.privateKey.armor();
    await expect(restoreIdentityBackup(JSON.stringify(backup), PASSPHRASE)).rejects.toThrow();
  });

  test("restoring drops fields a vault does not have", async () => {
    const { vault } = await createIdentityVault(ALICE, PASSPHRASE);
    const backup = JSON.parse(version1Backup(vault));
    backup.vault.note = "smuggled";
    const restored = await restoreIdentityBackup(JSON.stringify(backup), PASSPHRASE);
    expect(JSON.stringify(restored.vault)).not.toContain("smuggled");
  });

  test("a backup too large to restore is never created", async () => {
    const { vault } = await createIdentityVault(ALICE, PASSPHRASE);
    const contacts = { contacts: [{ name: "x".repeat(MAX_BACKUP_LENGTH) } as Contact], revoked: [] };
    await expect(createIdentityBackup(vault, PASSPHRASE, contacts)).rejects.toThrow("too large");
  });

  test("an imported identity without a name can rotate", async () => {
    const { privateKey } = await openpgp.generateKey({ userIDs: [{ email: ALICE.email }], format: "object" });
    const imported = await importPrivateKey(privateKey.armor(), "", PASSPHRASE);
    const { identity } = await rotateIdentityVault(imported.vault, PASSPHRASE);
    expect(identity.publicKey.primaryUser.email).toBe(ALICE.email);
  });
});

describe("limits", () => {
  test("a small message that expands enormously is refused", async () => {
    expect(OPENPGP_CONFIG.maxDecompressedMessageSize).toBe(32 * 1024 * 1024);
    const me = await generateIdentityKey(ALICE);
    const bomb = await openpgp.encrypt({
      message: await openpgp.createMessage({ text: "0".repeat(33 * 1024 * 1024) }),
      encryptionKeys: me.toPublic(), signingKeys: me,
      config: { ...OPENPGP_CONFIG, preferredCompressionAlgorithm: openpgp.enums.compression.zlib }
    });
    expect(bomb.length).toBeLessThan(1_000_000);
    await expect(decryptMessage(bomb, me, [me.toPublic()])).rejects.toThrow();
  }, 30_000);

  test("an unlock older than the time limit is locked even if the alarm never fired", async () => {
    const data: Record<string, unknown> = {};
    const area: SessionArea = {
      get: async (key) => ({ [key]: data[key] }),
      set: async (items) => { Object.assign(data, items); },
      remove: async (key) => { delete data[key]; }
    };
    await saveUnlockedIdentity(await createTemporaryIdentity(ALICE), area);
    expect(await loadUnlockedIdentity(area)).toBeDefined();
    await expireUnlockedIdentity(area);
    expect(Object.keys(data)).toHaveLength(1);

    const age = (minutes: number) => { (Object.values(data)[0] as { unlockedAt: number }).unlockedAt -= minutes * 60_000; };
    age(AUTO_LOCK_MINUTES);
    expect(await loadUnlockedIdentity(area)).toBeUndefined();
    expect(Object.keys(data)).toEqual([]);

    // An open page locks by itself, without anything asking for the key.
    await saveUnlockedIdentity(await createTemporaryIdentity(ALICE), area);
    age(AUTO_LOCK_MINUTES);
    await expireUnlockedIdentity(area);
    expect(Object.keys(data)).toEqual([]);
  });
});
