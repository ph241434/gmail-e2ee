// Changing the vault passphrase: the same keys under a new passphrase, or nothing at all.
// The key manager's side, with real windows and locks, is covered in e2e/changePassphrase.e2e.ts.
import { IDBFactory, IDBObjectStore } from "fake-indexeddb";
import * as openpgp from "openpgp";
import { afterEach, beforeAll, describe, expect, test, vi } from "vitest";
import { LOCK_MARK_KEY, SESSION_KEY } from "../extension/constants";
import {
  beginUnlock, clearUnlockedIdentity, commitAndLock, loadUnlockedIdentity, publishUnlockedIdentity, saveUnlockedIdentity,
  type SessionArea
} from "../extension/session";
import { createIdentityBackup, restoreIdentityBackup } from "../src/pgp/identityBackup";
import {
  changeVaultPassphrase, createIdentityVault, getDecryptionKeys, IDENTITY_VAULT_MAX_PASSPHRASE_LENGTH,
  IdentityVaultPassphraseError, IdentityVaultUnlockError, IdentityVaultVerificationError, rotateIdentityVault, sealIdentity,
  unlockIdentityVault, type IdentityVault, type UnlockedIdentity
} from "../src/pgp/identityVault";
import { inspectPublicKey } from "../src/pgp/keys";
import { decryptMessage, encryptMessage } from "../src/pgp/message";
import { IdentityVaultConflictError, loadIdentityVault, saveIdentityVault } from "../src/storage/identityVaultStorage";
import { getVaultView } from "../src/ui/keySession";
import { LockedMeanwhileError } from "../src/ui/sessionBridge";

const OLD = "the passphrase used so far";
const NEW = "a completely different one";
const NO_CONTACTS = { contacts: [], revoked: [] };
const PAVEL = { name: "Pavel", email: "pavel@example.test" };

/** An identity that was rotated twice, and one message to each of its three keys. */
let vault: IdentityVault;
let identity: UnlockedIdentity;
let mail: string[];

beforeAll(async () => {
  const first = await createIdentityVault(PAVEL, OLD);
  const second = await rotateIdentityVault(first.vault, OLD);
  ({ vault, identity } = await rotateIdentityVault(second.vault, OLD));
  mail = await Promise.all(getDecryptionKeys(identity).map((key, index) => encryptMessage(`to key ${index}`, [], key)));
});

afterEach(() => vi.restoreAllMocks());

const secrets = (unlocked: UnlockedIdentity) => getDecryptionKeys(unlocked).map((key) => Buffer.from(key.write()).toString("base64"));

describe("the vault", () => {
  test("holds exactly the same keys under the new passphrase only", async () => {
    const before = structuredClone(vault);
    const changed = await changeVaultPassphrase(vault, OLD, NEW);
    expect(vault).toEqual(before);

    const { kdf, iv, encryptedPrivateKey, ...kept } = changed;
    const { kdf: oldKdf, iv: oldIv, encryptedPrivateKey: oldSealed, ...expected } = vault;
    expect(kept).toEqual(expected);
    expect(kept.retiredFingerprints).toHaveLength(2);
    // Sealed afresh, with the same settings.
    expect(kdf.salt).not.toBe(oldKdf.salt);
    expect({ ...kdf, salt: "" }).toEqual({ ...oldKdf, salt: "" });
    expect(iv).not.toBe(oldIv);
    expect(encryptedPrivateKey).not.toBe(oldSealed);
    expect(JSON.stringify(changed)).not.toMatch(new RegExp(`${OLD}|${NEW}|PRIVATE KEY`));

    await expect(unlockIdentityVault(changed, OLD)).rejects.toBeInstanceOf(IdentityVaultUnlockError);
    const reopened = await unlockIdentityVault(changed, NEW);
    expect(secrets(reopened)).toEqual(secrets(identity));
    expect(reopened.publicKey.armoredKey).toBe(identity.publicKey.armoredKey);
  });

  test("still reads mail to the current and to every retired key, and signs as before", async () => {
    const reopened = await unlockIdentityVault(await changeVaultPassphrase(vault, OLD, NEW), NEW);
    const signers = getDecryptionKeys(identity).map((key) => key.toPublic());
    for (const [index, armored] of mail.entries()) {
      await expect(decryptMessage(armored, getDecryptionKeys(reopened), signers)).resolves.toMatchObject({ text: `to key ${index}` });
    }
    const sent = await encryptMessage("signed afterwards", [], reopened.privateKey);
    await expect(decryptMessage(sent, identity.privateKey, [identity.publicKey.key])).resolves.toMatchObject({ text: "signed afterwards" });
    // The identity that was unlocked all along was not wiped by the change.
    await expect(decryptMessage(mail[0], getDecryptionKeys(identity), signers)).resolves.toMatchObject({ text: "to key 0" });
  });

  test("can be changed again, and an expired identity can change its passphrase too", async () => {
    const third = "yet another passphrase";
    const twice = await changeVaultPassphrase(await changeVaultPassphrase(vault, OLD, NEW), NEW, third);
    expect(secrets(await unlockIdentityVault(twice, third))).toEqual(secrets(identity));

    vi.useFakeTimers({ now: new Date("2020-01-01"), toFake: ["Date"] });
    const { privateKey } = await openpgp.generateKey({
      userIDs: [PAVEL], type: "ecc", curve: "curve25519Legacy", keyExpirationTime: 60, format: "object"
    });
    vi.useRealTimers();
    const publicKey = await inspectPublicKey(privateKey.toPublic());
    expect(publicKey.validity).toBe("expired");
    const expired = await sealIdentity({ privateKey, publicKey, retiredKeys: [] }, OLD);
    const reopened = await unlockIdentityVault(await changeVaultPassphrase(expired, OLD, NEW), NEW);
    expect(reopened.publicKey.fingerprint).toBe(publicKey.fingerprint);
  });

  test.each([
    ["a wrong current passphrase", "not the right passphrase", NEW, IdentityVaultUnlockError],
    ["a current passphrase that is too short to be one", "short", NEW, IdentityVaultUnlockError],
    ["a new passphrase that is too short", OLD, "x".repeat(11), IdentityVaultPassphraseError],
    ["a short new passphrase, before trying the current one", "not the right passphrase", "x".repeat(11), IdentityVaultPassphraseError],
    ["an empty new passphrase", OLD, "", IdentityVaultPassphraseError],
    ["a new passphrase that is too long", OLD, "x".repeat(IDENTITY_VAULT_MAX_PASSPHRASE_LENGTH + 1), IdentityVaultPassphraseError],
    ["the same passphrase again", OLD, OLD, IdentityVaultPassphraseError]
  ])("refuses %s", async (_label, current, next, reason) => {
    await expect(changeVaultPassphrase(vault, current, next)).rejects.toBeInstanceOf(reason);
  });

  test("refuses a vault that was tampered with, even with the right passphrase", async () => {
    const other = (await createIdentityVault({ name: "Mallory", email: "mallory@example.test" }, OLD)).vault;
    for (const forged of [
      { ...vault, publicKeyArmored: other.publicKeyArmored },
      { ...vault, fingerprint: other.fingerprint, publicKeyArmored: other.publicKeyArmored },
      { ...vault, retiredFingerprints: vault.retiredFingerprints!.slice(1) },
      { ...vault, retiredFingerprints: undefined },
      { ...vault, encryptedPrivateKey: other.encryptedPrivateKey }
    ]) {
      await expect(changeVaultPassphrase(forged, OLD, NEW)).rejects.toBeInstanceOf(IdentityVaultUnlockError);
    }
  });

  test("never returns a vault that does not open, or that lost part of a key", async () => {
    const encrypt = crypto.subtle.encrypt.bind(crypto.subtle);
    const damage = vi.spyOn(crypto.subtle, "encrypt");
    damage.mockImplementationOnce(async (...args) => {
      const sealed = new Uint8Array(await encrypt(...args));
      sealed[10] ^= 1;
      return sealed.buffer;
    });
    await expect(changeVaultPassphrase(vault, OLD, NEW)).rejects.toBeInstanceOf(IdentityVaultVerificationError);

    // Without its subkey, a retired key keeps its fingerprint but can no longer read any mail.
    damage.mockImplementationOnce(async (algorithm, key, data) => {
      const keys = await openpgp.readPrivateKeys({ binaryKeys: new Uint8Array(data as Uint8Array<ArrayBuffer>) });
      keys[1].subkeys = [];
      return encrypt(algorithm, key, Buffer.concat(keys.map((each) => each.write())));
    });
    await expect(changeVaultPassphrase(vault, OLD, NEW)).rejects.toBeInstanceOf(IdentityVaultVerificationError);
    expect(damage).toHaveBeenCalledTimes(2);
    await expect(changeVaultPassphrase(vault, OLD, NEW)).resolves.toBeDefined();
  });
});

describe("backups", () => {
  test("each keeps the passphrase it was made with, and an older one brings the old passphrase back", async () => {
    const changed = await changeVaultPassphrase(vault, OLD, NEW);
    const [earlier, later] = await Promise.all([
      createIdentityBackup(vault, OLD, NO_CONTACTS), createIdentityBackup(changed, NEW, NO_CONTACTS)
    ]);
    await expect(restoreIdentityBackup(earlier, NEW)).rejects.toBeInstanceOf(IdentityVaultUnlockError);
    await expect(restoreIdentityBackup(later, OLD)).rejects.toBeInstanceOf(IdentityVaultUnlockError);
    expect(secrets((await restoreIdentityBackup(later, NEW)).identity)).toEqual(secrets(identity));
    const restored = await restoreIdentityBackup(earlier, OLD);
    expect(secrets(restored.identity)).toEqual(secrets(identity));
    await expect(unlockIdentityVault(restored.vault, OLD)).resolves.toBeDefined();
  });
});

test("is offered only for a saved vault that is unlocked", () => {
  expect(getVaultView(true, "vault").canChangePassphrase).toBe(true);
  for (const view of [getVaultView(false), getVaultView(true), getVaultView(false, "ephemeral"), getVaultView(true, "ephemeral")]) {
    expect(view.canChangePassphrase).toBe(false);
  }
});

describe("saving it", () => {
  test("a write that fails leaves the old vault and the old passphrase in force", async () => {
    const indexedDb = new IDBFactory();
    await saveIdentityVault(vault, undefined, indexedDb);
    const changed = await changeVaultPassphrase(vault, OLD, NEW);
    const put = IDBObjectStore.prototype.put;
    const failures: ((this: IDBObjectStore, ...args: Parameters<typeof put>) => ReturnType<typeof put>)[] = [
      () => { throw new DOMException("No room.", "QuotaExceededError"); },
      // Accepted at first, then given up on before it is complete.
      function (...args) { const request = put.apply(this, args); this.transaction.abort(); return request; }
    ];
    for (const failure of failures) {
      vi.spyOn(IDBObjectStore.prototype, "put").mockImplementationOnce(failure);
      await expect(saveIdentityVault(changed, vault, indexedDb)).rejects.toThrow("Unable to save the identity vault.");
      expect(await loadIdentityVault(indexedDb)).toEqual(vault);
    }
    expect(secrets(await unlockIdentityVault(await loadIdentityVault(indexedDb), OLD))).toEqual(secrets(identity));
  });

  test("a rotation saved meanwhile is kept, not undone", async () => {
    const indexedDb = new IDBFactory();
    await saveIdentityVault(vault, undefined, indexedDb);
    const [changed, rotated] = await Promise.all([changeVaultPassphrase(vault, OLD, NEW), rotateIdentityVault(vault, OLD)]);
    await saveIdentityVault(rotated.vault, vault, indexedDb);
    await expect(saveIdentityVault(changed, vault, indexedDb)).rejects.toBeInstanceOf(IdentityVaultConflictError);
    expect(await loadIdentityVault(indexedDb)).toEqual(rotated.vault);
  });

  test("of two changes at once, one wins and its passphrase opens the vault", async () => {
    const indexedDb = new IDBFactory();
    await saveIdentityVault(vault, undefined, indexedDb);
    const passphrases = [NEW, "the other window's choice"];
    const changed = await Promise.all(passphrases.map((next) => changeVaultPassphrase(vault, OLD, next)));
    const results = await Promise.allSettled(changed.map((next) => saveIdentityVault(next, vault, indexedDb)));
    expect(results.map(({ status }) => status).sort()).toEqual(["fulfilled", "rejected"]);
    const winner = passphrases[results.findIndex(({ status }) => status === "fulfilled")];
    expect(secrets(await unlockIdentityVault(await loadIdentityVault(indexedDb), winner))).toEqual(secrets(identity));
  });
});

describe("saving and locking as one step", () => {
  function memoryArea(): SessionArea & { data: Record<string, unknown> } {
    const data: Record<string, unknown> = {};
    return {
      data,
      get: async (key) => (key in data ? { [key]: structuredClone(data[key]) } : {}),
      set: async (items) => { Object.assign(data, structuredClone(items)); },
      remove: async (key) => { delete data[key]; }
    };
  }
  const current = async () => undefined;

  test("locks every page, and an unlock that began before with the old passphrase is refused", async () => {
    const area = memoryArea();
    await saveUnlockedIdentity(identity, area);
    const attempt = await beginUnlock(area);
    const slowUnlock = await beginUnlock(area);
    const commit = vi.fn(async () => expect(SESSION_KEY in area.data).toBe(true));
    await commitAndLock(attempt, commit, area);
    expect(commit).toHaveBeenCalledOnce();
    expect(Object.keys(area.data)).toEqual([LOCK_MARK_KEY]);
    await expect(publishUnlockedIdentity(identity, slowUnlock, current, area)).rejects.toBeInstanceOf(LockedMeanwhileError);
    expect(await loadUnlockedIdentity(area)).toBeUndefined();
    await publishUnlockedIdentity(identity, await beginUnlock(area), current, area);
    expect(await loadUnlockedIdentity(area)).toBeDefined();
  });

  test("saves nothing if the user locked meanwhile, also if someone has unlocked again since", async () => {
    const area = memoryArea();
    const commit = vi.fn(async () => undefined);
    await saveUnlockedIdentity(identity, area);
    const attempt = await beginUnlock(area);
    await clearUnlockedIdentity(area);
    await expect(commitAndLock(attempt, commit, area)).rejects.toBeInstanceOf(LockedMeanwhileError);
    await publishUnlockedIdentity(identity, await beginUnlock(area), current, area);
    await expect(commitAndLock(attempt, commit, area)).rejects.toBeInstanceOf(LockedMeanwhileError);
    expect(commit).not.toHaveBeenCalled();
    expect(await loadUnlockedIdentity(area)).toBeDefined();
  });

  test("saves nothing once the time limit has locked everything, which leaves no mark", async () => {
    const area = memoryArea();
    const commit = vi.fn(async () => undefined);
    await saveUnlockedIdentity(identity, area);
    const attempt = await beginUnlock(area);
    (area.data[SESSION_KEY] as { unlockedAt: number }).unlockedAt = 0;
    await expect(commitAndLock(attempt, commit, area)).rejects.toBeInstanceOf(LockedMeanwhileError);
    delete area.data[SESSION_KEY];
    await expect(commitAndLock(attempt, commit, area)).rejects.toBeInstanceOf(LockedMeanwhileError);
    expect(commit).not.toHaveBeenCalled();
  });

  test("a failed save locks nobody out", async () => {
    const area = memoryArea();
    await saveUnlockedIdentity(identity, area);
    const before = structuredClone(area.data);
    await expect(commitAndLock(await beginUnlock(area), async () => { throw new Error("disk full"); }, area)).rejects.toThrow("disk full");
    expect(area.data).toEqual(before);
  });
});
