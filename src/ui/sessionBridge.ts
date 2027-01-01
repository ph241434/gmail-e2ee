import type { UnlockedIdentity } from "../pgp/identityVault";

/** What another page did to the shared identity. */
export type SessionChange =
  | { locked: true }
  /** `sameKeys` is true when the identity that was already unlocked was only saved again. */
  | { locked: false; fingerprint: string; sameKeys: boolean };

/** Marks when an unlock began. It can be shared only if nobody has locked since. */
export type UnlockAttempt = string | undefined;

export class LockedMeanwhileError extends Error {
  constructor() {
    super("Gmail E2EE was locked in another window meanwhile. Unlock it again to continue.");
    this.name = "LockedMeanwhileError";
  }
}

export class UnlockedMeanwhileError extends Error {
  constructor() {
    super("Gmail E2EE was unlocked in another window meanwhile.");
    this.name = "UnlockedMeanwhileError";
  }
}

/**
 * Shares the unlocked identity with other pages of the same app. The web demo keeps it
 * in this page's memory only; the browser extension stores it in memory-only session
 * storage so the popup, key manager and Gmail frames lock and unlock together.
 */
export interface SessionBridge {
  /** False when the identity lives in this page only, so there is nothing to compare it with. */
  readonly shared: boolean;
  load(): Promise<UnlockedIdentity | undefined>;
  /** Call before the slow part of an unlock, and pass the result to `save`. */
  beginUnlock(): Promise<UnlockAttempt>;
  /**
   * Shares an identity. Refuses with LockedMeanwhileError if the user locked since `attempt`.
   * `assertCurrent` must throw if the identity's vault is no longer the saved one; no other
   * page can share an identity between that check and the write. A lock does not wait for
   * that, but it still wins, because it is looked for once more after the write.
   */
  save(identity: UnlockedIdentity, attempt: UnlockAttempt, assertCurrent: () => Promise<void>): Promise<void>;
  /**
   * Runs `commit`, which saves a change to the vault, and then locks every page. No other page
   * can share an identity in between, but these are two steps: if `commit` succeeds and this
   * still fails, the change is saved and the lock is not confirmed, which the user has to be
   * told. If `commit` fails, nothing is locked. Refuses with LockedMeanwhileError, without
   * running `commit`, if the identity was locked since `attempt`. An unlock that began before
   * this cannot be shared afterwards.
   */
  commitAndLock(attempt: UnlockAttempt, commit: () => Promise<void>): Promise<void>;
  /**
   * The same for a change that starts from a locked vault, as recovery does. Refuses with
   * UnlockedMeanwhileError, without running `commit`, if any page has unlocked the identity.
   */
  commitWhileLocked(commit: () => Promise<void>): Promise<void>;
  clear(): Promise<void>;
  /** Calls `listener` when any page unlocks, locks or switches the identity. */
  subscribe(listener: (change: SessionChange) => void): void;
  /** Tells other pages that saved contacts changed, so anything they decided from them is checked again. */
  announceContactsChanged(): Promise<void>;
  /** Calls `listener` when another page has changed the saved contacts. */
  subscribeContacts(listener: () => void): void;
}

const memoryOnly: SessionBridge = {
  shared: false,
  load: async () => undefined,
  beginUnlock: async () => undefined,
  save: async (_identity, _attempt, assertCurrent) => assertCurrent(),
  commitAndLock: async (_attempt, commit) => commit(),
  commitWhileLocked: async (commit) => commit(),
  clear: async () => undefined,
  subscribe: () => undefined,
  announceContactsChanged: async () => undefined,
  subscribeContacts: () => undefined
};

let bridge: SessionBridge = memoryOnly;

export function setSessionBridge(next: SessionBridge): void {
  bridge = next;
}

export function getSessionBridge(): SessionBridge {
  return bridge;
}
