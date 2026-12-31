import type { IdentityVault } from "../pgp/identityVault";
import { isSameOwner, type RecoveryCopy } from "../pgp/recovery";

// Separate from the RSA prototype's "gmail-e2ee" database so switching branches never mixes formats.
const DATABASE_NAME = "gmail-e2ee-openpgp";
const DATABASE_VERSION = 1;
const VAULT_STORE_NAME = "identity-vault";
const DEFAULT_VAULT_KEY = "default";
/** In the same store, so the vault and its recovery copy can be changed in one transaction. */
const RECOVERY_COPY_KEY = "recovery";

export class IdentityVaultStorageError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "IdentityVaultStorageError";
  }
}

export class IdentityVaultConflictError extends IdentityVaultStorageError {
  constructor() {
    super("The saved identity changed in another window, so nothing was replaced. Check it, then try again.");
    this.name = "IdentityVaultConflictError";
  }
}

/**
 * Saves a vault in place of `replaces`, the vault this window last loaded or saved
 * (undefined for none). If another window has changed it since, nothing is written:
 * overwriting an identity nobody meant to replace would lose its mail for good.
 *
 * A recovery copy of another identity is removed in the same step, because it would no longer
 * recover what is saved here. `renewed` replaces the copy, as after a key rotation.
 */
export async function saveIdentityVault(
  vault: IdentityVault,
  replaces: unknown | undefined,
  indexedDb: IDBFactory = indexedDB,
  renewed?: { copy: RecoveryCopy; replaces: unknown }
): Promise<void> {
  await changeVault({ vault: replaces, ...(renewed ? { copy: renewed.replaces } : {}) }, (store, copy) => {
    if (renewed) store.put(renewed.copy, RECOVERY_COPY_KEY);
    else if (copy !== undefined && !isSameOwner(copyVault(copy), vault)) store.delete(RECOVERY_COPY_KEY);
    store.put(vault, DEFAULT_VAULT_KEY);
  }, "Unable to save the identity vault.", indexedDb);
}

/** Saves a recovery copy of `vault` in place of `replaces`, unless another window has changed either since. */
export async function saveRecoveryCopy(
  copy: RecoveryCopy, vault: unknown, replaces: unknown | undefined, indexedDb: IDBFactory = indexedDB
): Promise<void> {
  await changeVault({ vault, copy: replaces }, (store) => store.put(copy, RECOVERY_COPY_KEY), "Unable to save the recovery copy.", indexedDb);
}

export async function deleteRecoveryCopy(
  vault: unknown, expected: unknown | undefined, indexedDb: IDBFactory = indexedDB
): Promise<void> {
  await changeVault({ vault, copy: expected }, (store) => store.delete(RECOVERY_COPY_KEY), "Unable to delete the recovery copy.", indexedDb);
}

/** `expected.copy` is compared only when it is given, also as undefined for none. */
async function changeVault(
  expected: { vault: unknown; copy?: unknown },
  change: (store: IDBObjectStore, copy: unknown) => void,
  failure: string,
  indexedDb: IDBFactory
): Promise<void> {
  const database = await openDatabase(indexedDb);
  let conflict = false;
  try {
    await new Promise<void>((resolve, reject) => {
      const transaction = database.transaction(VAULT_STORE_NAME, "readwrite");
      const store = transaction.objectStore(VAULT_STORE_NAME);
      const current = store.get(DEFAULT_VAULT_KEY);
      const copy = store.get(RECOVERY_COPY_KEY);
      // Compared and written in one transaction, so no other window can get in between.
      // Requests are answered in order, so both are known here.
      copy.onsuccess = () => {
        if (isSameVault(current.result, expected.vault) &&
            (!("copy" in expected) || isSameVault(copyVault(copy.result), copyVault(expected.copy)))) change(store, copy.result);
        else {
          conflict = true;
          transaction.abort();
        }
      };
      transaction.oncomplete = () => resolve();
      transaction.onerror = () => reject(transaction.error);
      transaction.onabort = () => reject(transaction.error);
    });
  } catch {
    throw conflict ? new IdentityVaultConflictError() : new IdentityVaultStorageError(failure);
  } finally {
    database.close();
  }
}

/** True when both are the same sealed vault, or both are absent. */
export function isSameVault(left: unknown, right: unknown): boolean {
  return vaultMark(left) === vaultMark(right);
}

function copyVault(copy: unknown): unknown {
  return copy === undefined ? undefined : (copy as Partial<RecoveryCopy> | null)?.vault ?? null;
}

/** Identifies one sealed vault. Salt and IV are random, so every sealing has its own mark. */
function vaultMark(vault: unknown): string | undefined {
  if (vault === undefined) return undefined;
  const { fingerprint, iv, encryptedPrivateKey } = (vault ?? {}) as Partial<IdentityVault>;
  return JSON.stringify([fingerprint, iv, encryptedPrivateKey]);
}

export async function loadIdentityVault(indexedDb: IDBFactory = indexedDB): Promise<unknown | undefined> {
  return load(DEFAULT_VAULT_KEY, "Unable to load the identity vault.", indexedDb);
}

export async function loadRecoveryCopy(indexedDb: IDBFactory = indexedDB): Promise<unknown | undefined> {
  return load(RECOVERY_COPY_KEY, "Unable to load the recovery copy.", indexedDb);
}

async function load(key: string, failure: string, indexedDb: IDBFactory): Promise<unknown | undefined> {
  const database = await openDatabase(indexedDb);

  try {
    const transaction = database.transaction(VAULT_STORE_NAME, "readonly");
    const completed = waitForTransaction(transaction);
    const request = transaction.objectStore(VAULT_STORE_NAME).get(key);
    const value = await waitForRequest(request);
    await completed;
    return value;
  } catch {
    throw new IdentityVaultStorageError(failure);
  } finally {
    database.close();
  }
}

/** Deletes `expected`, the vault this window last loaded or saved, and its recovery copy, unless another window changed it since. */
export async function deleteIdentityVault(
  expected: unknown | undefined,
  indexedDb: IDBFactory = indexedDB
): Promise<void> {
  await changeVault({ vault: expected }, (store) => {
    store.delete(DEFAULT_VAULT_KEY);
    store.delete(RECOVERY_COPY_KEY);
  }, "Unable to delete the identity vault.", indexedDb);
}

async function openDatabase(indexedDb: IDBFactory): Promise<IDBDatabase> {
  try {
    return await new Promise<IDBDatabase>((resolve, reject) => {
      const request = indexedDb.open(DATABASE_NAME, DATABASE_VERSION);

      request.onupgradeneeded = () => {
        const database = request.result;
        if (!database.objectStoreNames.contains(VAULT_STORE_NAME)) {
          database.createObjectStore(VAULT_STORE_NAME);
        }
      };
      request.onsuccess = () => resolve(request.result);
      request.onerror = () => reject(request.error);
      request.onblocked = () => reject(new Error("IndexedDB upgrade was blocked."));
    });
  } catch {
    throw new IdentityVaultStorageError("Unable to open local identity storage.");
  }
}

function waitForRequest<T>(request: IDBRequest<T>): Promise<T> {
  return new Promise((resolve, reject) => {
    request.onsuccess = () => resolve(request.result);
    request.onerror = () => reject(request.error);
  });
}

function waitForTransaction(transaction: IDBTransaction): Promise<void> {
  return new Promise((resolve, reject) => {
    transaction.oncomplete = () => resolve();
    transaction.onerror = () => reject(transaction.error);
    transaction.onabort = () => reject(transaction.error);
  });
}
