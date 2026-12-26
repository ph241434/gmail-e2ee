import type { IdentityVault } from "../pgp/identityVault";

// Separate from the RSA prototype's "gmail-e2ee" database so switching branches never mixes formats.
const DATABASE_NAME = "gmail-e2ee-openpgp";
const DATABASE_VERSION = 1;
const VAULT_STORE_NAME = "identity-vault";
const DEFAULT_VAULT_KEY = "default";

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
 */
export async function saveIdentityVault(
  vault: IdentityVault,
  replaces: unknown | undefined,
  indexedDb: IDBFactory = indexedDB
): Promise<void> {
  await changeVault(replaces, (store) => store.put(vault, DEFAULT_VAULT_KEY), "Unable to save the identity vault.", indexedDb);
}

async function changeVault(
  expected: unknown | undefined,
  change: (store: IDBObjectStore) => IDBRequest,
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
      // Compared and written in one transaction, so no other window can get in between.
      current.onsuccess = () => {
        if (isSameVault(current.result, expected)) change(store);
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

/** Identifies one sealed vault. Salt and IV are random, so every sealing has its own mark. */
function vaultMark(vault: unknown): string | undefined {
  if (vault === undefined) return undefined;
  const { fingerprint, iv, encryptedPrivateKey } = (vault ?? {}) as Partial<IdentityVault>;
  return JSON.stringify([fingerprint, iv, encryptedPrivateKey]);
}

export async function loadIdentityVault(
  indexedDb: IDBFactory = indexedDB
): Promise<unknown | undefined> {
  const database = await openDatabase(indexedDb);

  try {
    const transaction = database.transaction(VAULT_STORE_NAME, "readonly");
    const completed = waitForTransaction(transaction);
    const request = transaction.objectStore(VAULT_STORE_NAME).get(DEFAULT_VAULT_KEY);
    const vault = await waitForRequest(request);
    await completed;
    return vault;
  } catch {
    throw new IdentityVaultStorageError("Unable to load the identity vault.");
  } finally {
    database.close();
  }
}

/** Deletes `expected`, the vault this window last loaded or saved, unless another window changed it since. */
export async function deleteIdentityVault(
  expected: unknown | undefined,
  indexedDb: IDBFactory = indexedDB
): Promise<void> {
  await changeVault(expected, (store) => store.delete(DEFAULT_VAULT_KEY), "Unable to delete the identity vault.", indexedDb);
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
