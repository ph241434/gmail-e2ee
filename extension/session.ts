import * as openpgp from "openpgp";
import { base64ToArrayBuffer, bytesToBase64 } from "../src/crypto/encoding";
import { getDecryptionKeys, releaseIdentity, type UnlockedIdentity } from "../src/pgp/identityVault";
import { inspectPublicKey, OPENPGP_CONFIG } from "../src/pgp/keys";
import { LockedMeanwhileError, UnlockedMeanwhileError, type SessionBridge, type SessionChange, type UnlockAttempt } from "../src/ui/sessionBridge";
import { AUTO_LOCK_MINUTES, CONTACTS_CHANGED_KEY, LOCK_GUARD_DONE, LOCK_GUARD_PORT, LOCK_MARK_KEY, SESSION_KEY } from "./constants";

/** The part of chrome.storage.session this module uses, so tests can substitute it. */
export interface SessionArea {
  get(key: string): Promise<Record<string, unknown>>;
  set(items: Record<string, unknown>): Promise<void>;
  remove(key: string): Promise<void>;
}

/**
 * Unencrypted secret keys, current key first. This is only ever written to
 * chrome.storage.session, which Chrome keeps in memory, clears when the browser
 * closes, and hides from content scripts.
 */
interface StoredIdentity {
  version: 1;
  /** Of the current key, so a page can tell whose identity this is without loading a key. */
  fingerprint: string;
  keys: string[];
  unlockedAt: number;
  /** The lock mark this was unlocked under. Any lock since then leaves another mark, and this counts as locked. */
  lockMark?: string;
}

function sessionArea(): SessionArea {
  return chrome.storage.session;
}

/**
 * Runs one unlock or expiry at a time across all of the extension's pages, so none can
 * happen between another's check and its write. A lock does not wait for a turn.
 */
async function oneAtATime<T>(task: () => Promise<T>): Promise<T> {
  const locks = globalThis.navigator?.locks;
  return locks ? await locks.request("gmail-e2ee-session", task) as T : task();
}

async function readLockMark(area: SessionArea): Promise<UnlockAttempt> {
  const mark = (await area.get(LOCK_MARK_KEY))[LOCK_MARK_KEY];
  return typeof mark === "string" ? mark : undefined;
}

/** The stored identity, or `usable: false` with whatever is there if it was locked, has expired or cannot be read. */
async function readStored(area: SessionArea): Promise<{ usable: true; stored: StoredIdentity } | { usable: false; stored: unknown }> {
  const stored = (await area.get(SESSION_KEY))[SESSION_KEY];
  // Read second, so a lock that lands between the two is noticed.
  const mark = await readLockMark(area);
  return isStoredIdentity(stored) && stored.lockMark === mark && !hasExpired(stored) ? { usable: true, stored } : { usable: false, stored };
}

/** Whether this page may be showing something that needs the identity to be unlocked. */
let sawUnlocked = false;

/** Notes the point an unlock starts from. */
export function beginUnlock(area: SessionArea = sessionArea()): Promise<UnlockAttempt> {
  return oneAtATime(() => readLockMark(area));
}

/**
 * Shares an identity unlocked since `attempt`. Checking a passphrase takes a moment; if the
 * user locked during it, that lock is newer and wins.
 */
export function publishUnlockedIdentity(
  identity: UnlockedIdentity,
  attempt: UnlockAttempt,
  assertCurrent: () => Promise<void>,
  area: SessionArea = sessionArea()
): Promise<void> {
  return oneAtATime(async () => {
    await assertCurrent();
    if (await readLockMark(area) !== attempt) throw new LockedMeanwhileError();
    await saveUnlockedIdentity(identity, area, attempt);
    // A lock does not wait for its turn, so one can land between that check and the save.
    if (await readLockMark(area) !== attempt) {
      await area.remove(SESSION_KEY);
      throw new LockedMeanwhileError();
    }
    sawUnlocked = true;
  });
}

/** Only writes. Pages use publishUnlockedIdentity, which also checks that this is still wanted. */
export async function saveUnlockedIdentity(
  identity: UnlockedIdentity, area: SessionArea = sessionArea(), attempt?: UnlockAttempt
): Promise<void> {
  const stored: StoredIdentity = {
    version: 1,
    fingerprint: identity.publicKey.fingerprint,
    keys: getDecryptionKeys(identity).map((key) => bytesToBase64(new Uint8Array(key.write()))),
    unlockedAt: Date.now(),
    ...(attempt === undefined ? {} : { lockMark: attempt })
  };
  await area.set({ [SESSION_KEY]: stored });
}

/** Returns the shared unlocked identity, or undefined when locked. Unreadable data counts as locked and is removed. */
export async function loadUnlockedIdentity(area: SessionArea = sessionArea()): Promise<UnlockedIdentity | undefined> {
  const { usable, stored } = await readStored(area);
  if (stored === undefined) return undefined;
  let keys: openpgp.PrivateKey[] = [];
  try {
    if (!usable) throw new Error("Locked, timed out, or unexpected session data.");
    keys = await Promise.all(stored.keys.map((key) => openpgp.readPrivateKey({
      binaryKey: new Uint8Array(base64ToArrayBuffer(key)), config: OPENPGP_CONFIG
    })));
    const [privateKey, ...retiredKeys] = keys;
    if (keys.some((key) => !key.isDecrypted())) throw new Error("Session keys are not usable.");
    const publicKey = await inspectPublicKey(privateKey.toPublic());
    if (publicKey.fingerprint !== stored.fingerprint) throw new Error("Session keys do not match.");
    sawUnlocked = true;
    return { privateKey, publicKey, retiredKeys };
  } catch {
    if (keys.length) releaseIdentity({ privateKey: keys[0], retiredKeys: keys.slice(1) } as UnlockedIdentity);
    await removeUnusable(stored, area);
    return undefined;
  }
}

/**
 * Locks every page, and any unlock that is still in progress. Both requests leave at once,
 * before anything is waited for: the page that asks may be closed or reloaded in the same
 * moment, and whatever it still had to do is then lost.
 */
export async function clearUnlockedIdentity(area: SessionArea = sessionArea()): Promise<void> {
  await Promise.all([area.set({ [LOCK_MARK_KEY]: crypto.randomUUID() }), area.remove(SESSION_KEY)]);
}

/**
 * Saves a change to the vault and then locks every page, unless the identity was locked since
 * `attempt`. A lock that lands while `commit` is already saving does not stop the save, and
 * still locks. If the locking itself fails, this rejects although the change is saved.
 */
export function commitAndLock(
  attempt: UnlockAttempt,
  commit: () => Promise<void>,
  area: SessionArea = sessionArea()
): Promise<void> {
  return oneAtATime(async () => {
    // The time limit locks without leaving a mark, so look for both. An expired identity may still be
    // there; it is removed elsewhere, because removing it needs the turn that is held here.
    const { usable } = await readStored(area);
    if (!usable || await readLockMark(area) !== attempt) throw new LockedMeanwhileError();
    await commit();
    await clearUnlockedIdentity(area);
  });
}

/**
 * Saves a change that was made while locked, and refuses unlocks that began before it. Nothing
 * is saved if a page has unlocked the identity since: its owner knows the passphrase after all.
 */
export function commitWhileLocked(commit: () => Promise<void>, area: SessionArea = sessionArea()): Promise<void> {
  return oneAtATime(async () => {
    if ((await readStored(area)).usable) throw new UnlockedMeanwhileError();
    await commit();
    await clearUnlockedIdentity(area);
  });
}

/**
 * Passes `commit` to `run`, which saves it and then locks. From the moment `commit` starts, the
 * background worker stands by: if this page goes away before `run` has ended, the worker locks.
 * A page that is still there says itself how it went, and tells the user if locking failed.
 */
async function withLockGuard(commit: () => Promise<void>, run: (guarded: () => Promise<void>) => Promise<void>): Promise<void> {
  const guard: { port?: chrome.runtime.Port } = {};
  try {
    await run(() => {
      guard.port = chrome.runtime.connect({ name: LOCK_GUARD_PORT });
      return commit();
    });
  } finally {
    guard.port?.postMessage(LOCK_GUARD_DONE);
    guard.port?.disconnect();
  }
}

/** Removes an outdated, expired or unreadable identity, but never one that has replaced it meanwhile. */
function removeUnusable(unusable: unknown, area: SessionArea): Promise<void> {
  return oneAtATime(async () => {
    const stored = (await area.get(SESSION_KEY))[SESSION_KEY];
    if (JSON.stringify(stored) === JSON.stringify(unusable)) await area.remove(SESSION_KEY);
  });
}

/**
 * Chrome's alarm normally locks first, but alarms can be late, so every page applies the
 * time limit itself. A time in the future means the clock moved; that counts as expired.
 */
function hasExpired(stored: StoredIdentity): boolean {
  const age = Date.now() - stored.unlockedAt;
  if (firstSeen?.fingerprint !== stored.fingerprint || firstSeen.unlockedAt !== stored.unlockedAt) {
    firstSeen = { fingerprint: stored.fingerprint, unlockedAt: stored.unlockedAt, age, at: performance.now() };
  }
  // The computer's clock can be set back, so an open page also counts the time that has passed since it first looked.
  const counted = firstSeen.age + performance.now() - firstSeen.at;
  return Math.max(age, counted) >= AUTO_LOCK_MINUTES * 60_000 || age < -60_000;
}

/** The unlock this page looked at last, and how old it was at that moment. */
let firstSeen: { fingerprint: string; unlockedAt: number; age: number; at: number } | undefined;

/** Whose identity is unlocked, without loading any key. Locks every page if the time limit has passed. */
export async function readUnlockedFingerprint(area: SessionArea = sessionArea()): Promise<string | undefined> {
  const { usable, stored } = await readStored(area);
  if (usable) return stored.fingerprint;
  if (stored === undefined) return undefined;
  await removeUnusable(stored, area);
  return undefined;
}

/** Locks every page if the time limit has passed. */
export async function expireUnlockedIdentity(area: SessionArea = sessionArea()): Promise<void> {
  await readUnlockedFingerprint(area);
}

/** How often an open page checks for itself what it may have missed. */
export const EXPIRY_CHECK_MS = 30_000;

/** Says what a change to the stored identity means, without loading any key. */
export function describeSessionChange(change: { oldValue?: unknown; newValue?: unknown }): SessionChange {
  const { oldValue, newValue } = change;
  if (!isStoredIdentity(newValue)) return { locked: true };
  const sameKeys = isStoredIdentity(oldValue) && oldValue.keys.length === newValue.keys.length &&
    oldValue.keys.every((key, index) => key === newValue.keys[index]);
  return { locked: false, fingerprint: newValue.fingerprint, sameKeys };
}

/**
 * Calls `listener` whenever any extension page unlocks or locks. An open page also checks
 * regularly for itself, so a decrypted message does not stay on screen past the time limit,
 * or past a lock it was not told about.
 */
export function onUnlockedIdentityChanged(listener: (change: SessionChange) => void): void {
  const check = async () => {
    try {
      if (await readUnlockedFingerprint() !== undefined || !sawUnlocked) return;
    } catch {
      return;
    }
    sawUnlocked = false;
    listener({ locked: true });
  };
  setInterval(() => void check(), EXPIRY_CHECK_MS);
  document.addEventListener("visibilitychange", () => void check());
  chrome.storage.onChanged.addListener((changes, areaName) => {
    if (areaName !== "session" || !(SESSION_KEY in changes)) return;
    const change = describeSessionChange(changes[SESSION_KEY]);
    sawUnlocked = !change.locked;
    listener(change);
  });
}

/** Announcements made by this page, which already knows about them. */
const ownAnnouncements = new Set<unknown>();

export async function announceContactsChanged(area: SessionArea = sessionArea()): Promise<void> {
  const mark = crypto.randomUUID();
  ownAnnouncements.add(mark);
  await area.set({ [CONTACTS_CHANGED_KEY]: mark });
}

/** Calls `listener` whenever another page saves, verifies, unverifies or deletes a contact. */
export function onContactsChanged(listener: () => void): void {
  chrome.storage.onChanged.addListener((changes, areaName) => {
    if (areaName !== "session" || !(CONTACTS_CHANGED_KEY in changes)) return;
    if (!ownAnnouncements.delete(changes[CONTACTS_CHANGED_KEY].newValue)) listener();
  });
}

/** Lets the key manager page share its unlocked identity with the popup and Gmail frames. */
export const chromeSessionBridge: SessionBridge = {
  shared: true,
  load: () => loadUnlockedIdentity(),
  beginUnlock: () => beginUnlock(),
  save: (identity, attempt, assertCurrent) => publishUnlockedIdentity(identity, attempt, assertCurrent),
  commitAndLock: (attempt, commit) => withLockGuard(commit, (guarded) => commitAndLock(attempt, guarded)),
  commitWhileLocked: (commit) => withLockGuard(commit, (guarded) => commitWhileLocked(guarded)),
  clear: () => clearUnlockedIdentity(),
  subscribe: onUnlockedIdentityChanged,
  announceContactsChanged: () => announceContactsChanged(),
  subscribeContacts: onContactsChanged
};

function isStoredIdentity(value: unknown): value is StoredIdentity {
  if (typeof value !== "object" || value === null) return false;
  const candidate = value as Partial<StoredIdentity>;
  return candidate.version === 1 && typeof candidate.fingerprint === "string" && Array.isArray(candidate.keys) && candidate.keys.length > 0 &&
    candidate.keys.every((key) => typeof key === "string") && typeof candidate.unlockedAt === "number" &&
    (candidate.lockMark === undefined || typeof candidate.lockMark === "string");
}
