import { afterEach, beforeEach, describe, expect, test, vi } from "vitest";
import { AUTO_LOCK_MINUTES, LOCK_MARK_KEY, SESSION_KEY } from "../extension/constants";
import {
  announceContactsChanged,
  beginUnlock,
  clearUnlockedIdentity,
  describeSessionChange,
  loadUnlockedIdentity,
  readUnlockedFingerprint,
  publishUnlockedIdentity,
  saveUnlockedIdentity,
  type SessionArea
} from "../extension/session";
import { createIdentityVault, rotateIdentityVault } from "../src/pgp/identityVault";
import { decryptMessage, encryptMessage } from "../src/pgp/message";
import { LockedMeanwhileError } from "../src/ui/sessionBridge";

const PASSPHRASE = "extension session passphrase";

/** Stands in for chrome.storage.session: values are structured-cloned, as Chrome does. */
function memoryArea(): SessionArea & { data: Record<string, unknown> } {
  const data: Record<string, unknown> = {};
  return {
    data,
    get: async (key) => (key in data ? { [key]: structuredClone(data[key]) } : {}),
    set: async (items) => { Object.assign(data, structuredClone(items)); },
    remove: async (key) => { delete data[key]; }
  };
}

describe("extension session storage", () => {
  let area: ReturnType<typeof memoryArea>;

  beforeEach(() => {
    area = memoryArea();
  });

  afterEach(() => { vi.useRealTimers(); });

  test("is locked when nothing has been saved", async () => {
    await expect(loadUnlockedIdentity(area)).resolves.toBeUndefined();
  });

  test("shares an unlocked identity, retired keys included, as a working copy", async () => {
    const created = await createIdentityVault({ name: "Pavel", email: "pavel@example.test" }, PASSPHRASE);
    const oldMail = await encryptMessage("Before rotation", [], created.identity.privateKey);
    const { identity } = await rotateIdentityVault(created.vault, PASSPHRASE);
    await saveUnlockedIdentity(identity, area);

    const shared = await loadUnlockedIdentity(area);
    expect(shared?.publicKey.fingerprint).toBe(identity.publicKey.fingerprint);
    expect(shared?.publicKey.primaryUser).toEqual({ name: "Pavel", email: "pavel@example.test" });
    expect(shared?.retiredKeys).toHaveLength(1);
    // The copy can sign new mail and still open mail sent to the retired key.
    const newMail = await encryptMessage("After rotation", [], shared!.privateKey);
    await expect(decryptMessage(newMail, identity.privateKey, [identity.publicKey.key])).resolves.toMatchObject({ text: "After rotation" });
    await expect(decryptMessage(oldMail, [shared!.privateKey, ...shared!.retiredKeys], [created.identity.publicKey.key]))
      .resolves.toMatchObject({ text: "Before rotation" });
  });

  test("clearing locks every page", async () => {
    const { identity } = await createIdentityVault({ name: "Pavel", email: "pavel@example.test" }, PASSPHRASE);
    await saveUnlockedIdentity(identity, area);
    await clearUnlockedIdentity(area);
    // All that is left is a random mark, which tells an unlock still in progress about the lock.
    expect(area.data).toEqual({ [LOCK_MARK_KEY]: expect.stringMatching(/^[0-9a-f-]{36}$/) });
    await expect(loadUnlockedIdentity(area)).resolves.toBeUndefined();
  });

  test("tells whose identity is unlocked without loading a key, and locks when the time is up", async () => {
    const { identity } = await createIdentityVault({ name: "Pavel", email: "pavel@example.test" }, PASSPHRASE);
    await expect(readUnlockedFingerprint(area)).resolves.toBeUndefined();
    await saveUnlockedIdentity(identity, area);
    await expect(readUnlockedFingerprint(area)).resolves.toBe(identity.publicKey.fingerprint);

    (area.data[SESSION_KEY] as { unlockedAt: number }).unlockedAt = 0;
    await expect(readUnlockedFingerprint(area)).resolves.toBeUndefined();
    expect(SESSION_KEY in area.data).toBe(false);
  });

  test("an unlock is shared only if nobody locked since it began, even if someone unlocked in between", async () => {
    const { identity } = await createIdentityVault({ name: "Pavel", email: "pavel@example.test" }, PASSPHRASE);
    const current = async () => undefined;
    const slow = await beginUnlock(area);
    await publishUnlockedIdentity(identity, await beginUnlock(area), current, area);
    // Two unlocks may overlap; only a lock makes the slower one out of date.
    await publishUnlockedIdentity(identity, slow, current, area);
    expect(await loadUnlockedIdentity(area)).toBeDefined();

    await clearUnlockedIdentity(area);
    await expect(publishUnlockedIdentity(identity, slow, current, area)).rejects.toBeInstanceOf(LockedMeanwhileError);
    expect(await loadUnlockedIdentity(area)).toBeUndefined();

    const refused = async () => { throw new Error("replaced"); };
    await expect(publishUnlockedIdentity(identity, await beginUnlock(area), refused, area)).rejects.toThrow("replaced");
    expect(await loadUnlockedIdentity(area)).toBeUndefined();
    await publishUnlockedIdentity(identity, await beginUnlock(area), current, area);
    expect(await loadUnlockedIdentity(area)).toBeDefined();
  });

  test("a lock does not wait for a turn, and wins against an unlock that is being saved", async () => {
    const { identity } = await createIdentityVault({ name: "Pavel", email: "pavel@example.test" }, PASSPHRASE);
    // Everything is asked for before the first answer, so a page that goes away has locked all the same.
    const asked: string[] = [];
    const watched: SessionArea = {
      ...area,
      set: (items) => { asked.push(...Object.keys(items)); return area.set(items); },
      remove: (key) => { asked.push(key); return area.remove(key); }
    };
    await saveUnlockedIdentity(identity, area);
    const locking = clearUnlockedIdentity(watched);
    expect(asked).toEqual([LOCK_MARK_KEY, SESSION_KEY]);
    await locking;

    // The lock lands after the unlock has checked for one, just before it saves.
    const attempt = await beginUnlock(area);
    const lateLock: SessionArea = {
      ...area,
      set: async (items) => {
        await clearUnlockedIdentity(area);
        await area.set(items);
      }
    };
    await expect(publishUnlockedIdentity(identity, attempt, async () => undefined, lateLock)).rejects.toBeInstanceOf(LockedMeanwhileError);
    expect(await loadUnlockedIdentity(area)).toBeUndefined();
  });

  test("an identity saved after a lock stays locked, even if the page saving it goes away", async () => {
    const { identity } = await createIdentityVault({ name: "Pavel", email: "pavel@example.test" }, PASSPHRASE);
    const goesAway = (): SessionArea => ({
      ...area,
      set: async (items) => {
        await clearUnlockedIdentity(area);
        await area.set(items);
        saved();
        // Nothing of the page runs after this. A closed page also gives up its turn, which
        // a promise that never settles would keep for good where there are browser locks.
        throw new Error("The page is gone.");
      }
    });
    let saved: () => void = () => undefined;
    for (const read of [loadUnlockedIdentity, readUnlockedFingerprint]) {
      const attempt = await beginUnlock(area);
      const written = new Promise<void>((done) => { saved = done; });
      const publishing = publishUnlockedIdentity(identity, attempt, async () => undefined, goesAway());
      await expect(publishing).rejects.toThrow("The page is gone.");
      await written;
      expect(SESSION_KEY in area.data).toBe(true);
      await expect(read(area)).resolves.toBeUndefined();
      expect(SESSION_KEY in area.data).toBe(false);
    }
    await publishUnlockedIdentity(identity, await beginUnlock(area), async () => undefined, area);
    expect(await loadUnlockedIdentity(area)).toBeDefined();
  });

  test("an open page keeps to the time limit when the computer's clock changes", async () => {
    const { identity } = await createIdentityVault({ name: "Pavel", email: "pavel@example.test" }, PASSPHRASE);
    vi.useFakeTimers({ toFake: ["Date", "performance"] });
    await saveUnlockedIdentity(identity, area);
    await expect(readUnlockedFingerprint(area)).resolves.toBeDefined();
    vi.advanceTimersByTime((AUTO_LOCK_MINUTES - 1) * 60_000);
    vi.setSystemTime(Date.now() - (AUTO_LOCK_MINUTES - 2) * 60_000);
    await expect(readUnlockedFingerprint(area)).resolves.toBeDefined();
    vi.advanceTimersByTime(60_000);
    await expect(readUnlockedFingerprint(area)).resolves.toBeUndefined();
  });

  test("an unlock that seems to lie in the future counts as expired", async () => {
    const { identity } = await createIdentityVault({ name: "Pavel", email: "pavel@example.test" }, PASSPHRASE);
    await saveUnlockedIdentity(identity, area);
    const stored = area.data[SESSION_KEY] as { unlockedAt: number };
    // Clocks are corrected by a few seconds all the time; that alone locks nothing.
    stored.unlockedAt = Date.now() + 30_000;
    await expect(readUnlockedFingerprint(area)).resolves.toBeDefined();
    stored.unlockedAt = Date.now() + 120_000;
    await expect(readUnlockedFingerprint(area)).resolves.toBeUndefined();
    expect(SESSION_KEY in area.data).toBe(false);
  });

  test("removing an expired identity leaves one that was unlocked meanwhile", async () => {
    const { identity } = await createIdentityVault({ name: "Pavel", email: "pavel@example.test" }, PASSPHRASE);
    await saveUnlockedIdentity(identity, area);
    (area.data[SESSION_KEY] as { unlockedAt: number }).unlockedAt = 0;
    let reads = 0;
    const unlockedMeanwhile: SessionArea = {
      ...area,
      get: async (key) => {
        const answer = await area.get(key);
        // Right after the expired identity was read, and before it is removed.
        if (key === SESSION_KEY && ++reads === 1) await saveUnlockedIdentity(identity, area);
        return answer;
      }
    };
    await expect(readUnlockedFingerprint(unlockedMeanwhile)).resolves.toBeUndefined();
    await expect(readUnlockedFingerprint(area)).resolves.toBe(identity.publicKey.fingerprint);
  });

  test("a change to the session is told apart as a lock, another identity, or the same one again", async () => {
    const [first, second] = await Promise.all(["a@example.test", "b@example.test"].map((email) =>
      createIdentityVault({ name: "Pavel", email }, PASSPHRASE)));
    const stored = async (identity: typeof first.identity) => {
      await saveUnlockedIdentity(identity, area);
      return structuredClone(area.data[SESSION_KEY]);
    };
    const [one, again, two] = [await stored(first.identity), await stored(first.identity), await stored(second.identity)];
    const fingerprint = second.identity.publicKey.fingerprint;
    expect(describeSessionChange({ oldValue: one })).toEqual({ locked: true });
    expect(describeSessionChange({ oldValue: one, newValue: "unreadable" })).toEqual({ locked: true });
    expect(describeSessionChange({ oldValue: one, newValue: again })).toMatchObject({ locked: false, sameKeys: true });
    expect(describeSessionChange({ oldValue: one, newValue: two })).toEqual({ locked: false, fingerprint, sameKeys: false });
    expect(describeSessionChange({ newValue: two })).toEqual({ locked: false, fingerprint, sameKeys: false });
  });

  test("announcing a contact change reveals nothing about the contact", async () => {
    await announceContactsChanged(area);
    expect(Object.values(area.data)).toEqual([expect.stringMatching(/^[0-9a-f-]{36}$/)]);
  });

  test.each([
    ["an unexpected shape", { version: 2, keys: ["AAAA"], unlockedAt: 0 }],
    ["no keys", { version: 1, fingerprint: "", keys: [], unlockedAt: Date.now() }],
    ["garbage key data", { version: 1, fingerprint: "", keys: ["AAAA"], unlockedAt: Date.now() }],
    ["a string", "unlocked"]
  ])("treats %s as locked and removes it", async (_label, value) => {
    area.data[SESSION_KEY] = value;
    await expect(loadUnlockedIdentity(area)).resolves.toBeUndefined();
    expect(area.data).toEqual({});
  });
});
