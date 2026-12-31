// Recovery with a code set up in advance. The key manager's side is covered in e2e/recovery.e2e.ts.
import { readFile } from "node:fs/promises";
import { IDBFactory, IDBObjectStore } from "fake-indexeddb";
import { afterEach, beforeAll, beforeEach, describe, expect, test, vi } from "vitest";
import { LOCK_MARK_KEY, SESSION_KEY } from "../extension/constants";
import { beginUnlock, commitWhileLocked, publishUnlockedIdentity, saveUnlockedIdentity, type SessionArea } from "../extension/session";
import { createLockedVaultBackup, restoreIdentityBackup } from "../src/pgp/identityBackup";
import {
  changeVaultPassphrase, createIdentityVault, getDecryptionKeys, IdentityVaultUnlockError, rotateIdentityVault,
  unlockIdentityVault, type IdentityVault, type UnlockedIdentity
} from "../src/pgp/identityVault";
import { decryptMessage, encryptMessage } from "../src/pgp/message";
import {
  createRecoveryCode, createRecoveryCopy, formatRecoveryCode, getRecoveryState, keysMissingFromCopy, openRecoveryCopy,
  parseRecoveryCode, readRecoveryFile, RecoveryCodeError, RecoveryError, sealRecoveryCopy, type RecoveryCopy
} from "../src/pgp/recovery";
import {
  deleteIdentityVault, deleteRecoveryCopy, IdentityVaultConflictError, loadIdentityVault, loadRecoveryCopy,
  saveIdentityVault, saveRecoveryCopy
} from "../src/storage/identityVaultStorage";
import { LockedMeanwhileError, UnlockedMeanwhileError } from "../src/ui/sessionBridge";

const PASSPHRASE = "the passphrase used so far";
const NEW = "a completely different one";
const ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";

/** `vault` was rotated once; `rotated` is the same identity after one more rotation. */
let original: IdentityVault;
let vault: IdentityVault;
let identity: UnlockedIdentity;
let rotated: { vault: IdentityVault; identity: UnlockedIdentity };
let stranger: IdentityVault;
let code: string;
let copy: RecoveryCopy;

beforeAll(async () => {
  const first = await createIdentityVault({ name: "Pavel", email: "pavel@example.test" }, PASSPHRASE);
  original = first.vault;
  ({ vault, identity } = await rotateIdentityVault(original, PASSPHRASE));
  rotated = await rotateIdentityVault(vault, PASSPHRASE);
  stranger = (await createIdentityVault({ name: "Mallory", email: "mallory@example.test" }, PASSPHRASE)).vault;
  ({ code, copy } = await createRecoveryCopy(vault, PASSPHRASE));
});

afterEach(() => vi.restoreAllMocks());

const secrets = (unlocked: UnlockedIdentity) => getDecryptionKeys(unlocked).map((key) => Buffer.from(key.write()).toString("base64"));
const refusal = (typed: string) => {
  try {
    parseRecoveryCode(typed);
  } catch (error) {
    return error;
  }
  return undefined;
};

describe("the code", () => {
  test("has 30 random characters and two that follow from them, and reads back", () => {
    const codes = Array.from({ length: 300 }, createRecoveryCode);
    expect(new Set(codes).size).toBe(300);
    expect(new Set(codes.flatMap((each) => [...each.slice(0, 30)])).size).toBe(32);
    for (const each of codes) {
      expect(each).toMatch(new RegExp(`^[${ALPHABET}]{32}$`));
      expect(formatRecoveryCode(each)).toMatch(/^(.{4}-){7}.{4}$/);
      expect(parseRecoveryCode(formatRecoveryCode(each))).toBe(each);
    }
  });

  test("does not care about capitals, spaces, dashes or look-alikes", () => {
    const typed = formatRecoveryCode(code).toLowerCase().replaceAll("-", " \u2013 ").replaceAll("0", "o").replaceAll("1", "l");
    expect(parseRecoveryCode(`  ${typed}\n`)).toBe(code);
    expect(parseRecoveryCode(code.replaceAll("1", "I"))).toBe(code);
  });

  test("notices every single wrong character and every swap of two neighbours", () => {
    for (let at = 0; at < code.length; at += 1) {
      for (const other of ALPHABET.replace(code[at], "")) {
        expect(refusal(code.slice(0, at) + other + code.slice(at + 1))).toBeInstanceOf(RecoveryCodeError);
      }
      if (at + 1 < code.length && code[at] !== code[at + 1]) {
        expect(refusal(code.slice(0, at) + code[at + 1] + code[at] + code.slice(at + 2))).toBeInstanceOf(RecoveryCodeError);
      }
    }
    for (const typed of ["", code.slice(1), `${code}0`, `U${code.slice(1)}`, `\u00e9${code.slice(1)}`]) {
      expect(refusal(typed)).toBeInstanceOf(RecoveryCodeError);
    }
  });
});

describe("the recovery copy", () => {
  test("opens with the code to exactly the same keys, and holds no trace of code or passphrase", async () => {
    expect(secrets(await openRecoveryCopy(copy, code))).toEqual(secrets(identity));
    const text = JSON.stringify(copy);
    for (const secret of [code, formatRecoveryCode(code), code.slice(0, 8), PASSPHRASE, "PRIVATE KEY"]) expect(text).not.toContain(secret);
    expect(copy.vault.kdf.salt).not.toBe(vault.kdf.salt);
    await expect(unlockIdentityVault(copy.vault, PASSPHRASE)).rejects.toBeInstanceOf(IdentityVaultUnlockError);
    await expect(unlockIdentityVault(vault, code)).rejects.toBeInstanceOf(IdentityVaultUnlockError);
  });

  test("cannot be made without the vault's passphrase", async () => {
    await expect(createRecoveryCopy(vault, "not the right passphrase")).rejects.toBeInstanceOf(IdentityVaultUnlockError);
  });

  test("refuses another code, and a copy that was changed, in the same way", async () => {
    const theirs = await createRecoveryCopy(stranger, PASSPHRASE);
    const flipped = { ...copy.vault, encryptedPrivateKey: `${copy.vault.encryptedPrivateKey[0] === "A" ? "B" : "A"}${copy.vault.encryptedPrivateKey.slice(1)}` };
    const attempts: [RecoveryCopy, string][] = [
      [copy, createRecoveryCode()],
      [theirs.copy, code],
      [{ ...copy, vault: flipped }, code],
      [{ ...copy, vault: { ...copy.vault, publicKeyArmored: stranger.publicKeyArmored } }, code],
      [{ ...copy, vault: { ...copy.vault, retiredFingerprints: undefined } }, code]
    ];
    const messages = new Set<string>();
    for (const [candidate, typed] of attempts) {
      const error = await openRecoveryCopy(candidate, typed).catch((reason: unknown) => reason);
      expect(error).toBeInstanceOf(RecoveryCodeError);
      messages.add((error as Error).message);
    }
    expect(messages.size).toBe(1);
  });

  test("becomes a vault under a new passphrase that reads mail to every key", async () => {
    const recovered = await unlockIdentityVault(await changeVaultPassphrase(copy.vault, code, NEW), NEW);
    expect(secrets(recovered)).toEqual(secrets(identity));
    for (const key of getDecryptionKeys(identity)) {
      const armored = await encryptMessage("before it was forgotten", [], key);
      await expect(decryptMessage(armored, getDecryptionKeys(recovered), [key.toPublic()])).resolves.toMatchObject({ text: "before it was forgotten" });
    }
  });

  test("reads back from a file, and other files are refused", () => {
    expect(readRecoveryFile(JSON.stringify({ ...copy, extra: "dropped" }))).toEqual(copy);
    for (const [text, says] of [
      ["not json", "not a recovery file"],
      ["null", "not a recovery file"],
      [JSON.stringify({ type: "gmail-e2ee-identity-backup", version: 1, vault }), "not a recovery file"],
      [JSON.stringify({ ...copy, version: 2 }), "newer version"],
      [JSON.stringify({ ...copy, vault: {} }), "damaged or incomplete"],
      [JSON.stringify({ ...copy, createdAt: "never" }), "damaged or incomplete"]
    ]) {
      expect(() => readRecoveryFile(text)).toThrow(says);
      expect(() => readRecoveryFile(text)).toThrow(RecoveryError);
    }
  });
});

describe("whether the copy still fits the vault", () => {
  test("follows from the public details alone", async () => {
    expect(getRecoveryState(undefined, vault)).toBe("off");
    expect(getRecoveryState(copy, undefined)).toBe("off");
    expect(getRecoveryState(copy, vault)).toBe("current");
    expect(getRecoveryState(copy, await changeVaultPassphrase(vault, PASSPHRASE, NEW))).toBe("current");
    expect(getRecoveryState(copy, rotated.vault)).toBe("outdated");
    expect(getRecoveryState(copy, original)).toBe("outdated");
    expect(getRecoveryState(copy, { ...vault, publicKeyArmored: "with another subkey" })).toBe("outdated");
    expect(getRecoveryState(copy, stranger)).toBe("foreign");
    for (const damaged of [null, 5, {}, { fingerprint: 5, retiredFingerprints: "x" }]) {
      expect(getRecoveryState(copy, damaged)).toBe("foreign");
      expect(getRecoveryState(damaged, vault)).toBe("foreign");
    }
  });

  test("names the keys that going back to the copy would lose", () => {
    expect(keysMissingFromCopy(copy, rotated.vault)).toEqual([rotated.vault.fingerprint]);
    expect(keysMissingFromCopy(copy, vault)).toEqual([]);
    expect(keysMissingFromCopy(copy, original)).toEqual([]);
    expect(keysMissingFromCopy(copy, stranger)).toEqual([stranger.fingerprint]);
  });

  test("a locked vault can be kept as a file, which its own passphrase still restores", async () => {
    const restored = await restoreIdentityBackup(createLockedVaultBackup(rotated.vault), PASSPHRASE);
    expect(secrets(restored.identity)).toEqual(secrets(rotated.identity));
    expect(restored.contacts).toBeUndefined();
  });
});

describe("storage", () => {
  let db: IDBFactory;

  beforeEach(async () => {
    db = new IDBFactory();
    await saveIdentityVault(vault, undefined, db);
  });
  const saved = async () => [await loadIdentityVault(db), await loadRecoveryCopy(db)];

  test("a vault and a backup from before recovery existed open as they did, with recovery off", async () => {
    // Made by an earlier version, with a disposable identity.
    const file = await readFile(new URL("./fixtures/identity-backup-v1.json", import.meta.url), "utf8");
    const old = JSON.parse(file).vault;
    db = new IDBFactory();
    await saveIdentityVault(old, undefined, db);
    expect(await saved()).toEqual([old, undefined]);
    await expect(unlockIdentityVault(await loadIdentityVault(db), "synthetic version 1 backup")).resolves.toBeDefined();
    await expect(restoreIdentityBackup(file, "synthetic version 1 backup")).resolves.toBeDefined();
    // It can have recovery added without being converted.
    const added = await createRecoveryCopy(old, "synthetic version 1 backup");
    await saveRecoveryCopy(added.copy, old, undefined, db);
    expect(await saved()).toEqual([old, added.copy]);
  });

  test("the copy stays through a passphrase change and a rotation, and goes with another identity", async () => {
    await saveRecoveryCopy(copy, vault, undefined, db);
    const changed = await changeVaultPassphrase(vault, PASSPHRASE, NEW);
    await saveIdentityVault(changed, vault, db);
    expect(await saved()).toEqual([changed, copy]);
    await saveIdentityVault(rotated.vault, changed, db);
    expect(await saved()).toEqual([rotated.vault, copy]);
    await saveIdentityVault(original, rotated.vault, db);
    expect(await saved()).toEqual([original, copy]);
    await saveIdentityVault(stranger, original, db);
    expect(await saved()).toEqual([stranger, undefined]);
  });

  test("a rotation can renew it in the same step", async () => {
    await saveRecoveryCopy(copy, vault, undefined, db);
    const renewed = await sealRecoveryCopy(rotated.identity, code);
    await saveIdentityVault(rotated.vault, vault, db, { copy: renewed, replaces: copy });
    expect(await saved()).toEqual([rotated.vault, renewed]);
    expect(getRecoveryState(renewed, rotated.vault)).toBe("current");
    expect(secrets(await openRecoveryCopy(renewed, code))).toEqual(secrets(rotated.identity));
  });

  test("goes with the vault when that is deleted, and can be deleted alone", async () => {
    await saveRecoveryCopy(copy, vault, undefined, db);
    await deleteRecoveryCopy(vault, copy, db);
    expect(await saved()).toEqual([vault, undefined]);
    await saveRecoveryCopy(copy, vault, undefined, db);
    await deleteIdentityVault(vault, db);
    expect(await saved()).toEqual([undefined, undefined]);
  });

  test("a window that has not seen the newest vault or copy changes neither", async () => {
    const newer = await sealRecoveryCopy(identity, createRecoveryCode());
    await saveRecoveryCopy(newer, vault, undefined, db);
    const attempts = [
      saveRecoveryCopy(copy, vault, undefined, db),
      saveRecoveryCopy(copy, vault, copy, db),
      saveRecoveryCopy(copy, stranger, newer, db),
      deleteRecoveryCopy(vault, copy, db),
      deleteRecoveryCopy(vault, undefined, db),
      saveIdentityVault(rotated.vault, vault, db, { copy, replaces: copy }),
      saveIdentityVault(rotated.vault, rotated.vault, db),
      deleteIdentityVault(rotated.vault, db)
    ];
    for (const attempt of attempts) await expect(attempt).rejects.toBeInstanceOf(IdentityVaultConflictError);
    expect(await saved()).toEqual([vault, newer]);
  });

  test("a write that fails half way leaves both as they were", async () => {
    await saveRecoveryCopy(copy, vault, undefined, db);
    const renewed = await sealRecoveryCopy(rotated.identity, code);
    const put = IDBObjectStore.prototype.put;
    let puts = 0;
    vi.spyOn(IDBObjectStore.prototype, "put").mockImplementation(function (this: IDBObjectStore, ...args: Parameters<typeof put>) {
      puts += 1;
      if (puts === 2) throw new DOMException("No room.", "QuotaExceededError");
      return put.apply(this, args);
    });
    await expect(saveIdentityVault(rotated.vault, vault, db, { copy: renewed, replaces: copy })).rejects.toThrow("Unable to save the identity vault.");
    vi.restoreAllMocks();
    expect(await saved()).toEqual([vault, copy]);
  });
});

describe("saving what was recovered", () => {
  function memoryArea(): SessionArea & { data: Record<string, unknown> } {
    const data: Record<string, unknown> = {};
    return {
      data,
      get: async (key) => (key in data ? { [key]: structuredClone(data[key]) } : {}),
      set: async (items) => { Object.assign(data, structuredClone(items)); },
      remove: async (key) => { delete data[key]; }
    };
  }

  test("refuses an unlock that began before it with the old passphrase", async () => {
    const area = memoryArea();
    const slowUnlock = await beginUnlock(area);
    const commit = vi.fn(async () => undefined);
    await commitWhileLocked(commit, area);
    expect(commit).toHaveBeenCalledOnce();
    expect(Object.keys(area.data)).toEqual([LOCK_MARK_KEY]);
    await expect(publishUnlockedIdentity(identity, slowUnlock, async () => undefined, area)).rejects.toBeInstanceOf(LockedMeanwhileError);
  });

  test("saves nothing if another window has unlocked meanwhile, and leaves that unlocked", async () => {
    const area = memoryArea();
    await saveUnlockedIdentity(identity, area);
    const before = structuredClone(area.data);
    const commit = vi.fn(async () => undefined);
    await expect(commitWhileLocked(commit, area)).rejects.toBeInstanceOf(UnlockedMeanwhileError);
    expect(commit).not.toHaveBeenCalled();
    expect(area.data).toEqual(before);
    // Past the time limit it counts as locked.
    (area.data[SESSION_KEY] as { unlockedAt: number }).unlockedAt = 0;
    await commitWhileLocked(commit, area);
    expect(commit).toHaveBeenCalledOnce();
    expect(Object.keys(area.data)).toEqual([LOCK_MARK_KEY]);
  });

  test("a failed save leaves everything as it was", async () => {
    const area = memoryArea();
    await expect(commitWhileLocked(async () => { throw new Error("disk full"); }, area)).rejects.toThrow("disk full");
    expect(area.data).toEqual({});
  });
});
