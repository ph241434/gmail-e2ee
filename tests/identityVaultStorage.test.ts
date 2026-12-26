import { IDBFactory } from "fake-indexeddb";
import { beforeEach, describe, expect, test } from "vitest";
import type { IdentityVault } from "../src/pgp/identityVault";
import {
  deleteIdentityVault,
  IdentityVaultConflictError,
  loadIdentityVault,
  saveIdentityVault
} from "../src/storage/identityVaultStorage";

describe("identity vault IndexedDB storage", () => {
  let indexedDb: IDBFactory;

  beforeEach(() => {
    indexedDb = new IDBFactory();
  });

  test("returns undefined when no vault has been saved", async () => {
    await expect(loadIdentityVault(indexedDb)).resolves.toBeUndefined();
  });

  test("saves and loads the complete versioned vault object", async () => {
    const vault = exampleVault();

    await saveIdentityVault(vault, undefined, indexedDb);

    await expect(loadIdentityVault(indexedDb)).resolves.toEqual(vault);
  });

  test("replaces the previous vault atomically at the stable storage key", async () => {
    const first = exampleVault();
    const second = { ...exampleVault(), encryptedPrivateKey: "c2Vjb25k" };

    await saveIdentityVault(first, undefined, indexedDb);
    await saveIdentityVault(second, first, indexedDb);

    await expect(loadIdentityVault(indexedDb)).resolves.toEqual(second);
  });

  test("deletes a saved vault", async () => {
    await saveIdentityVault(exampleVault(), undefined, indexedDb);

    await deleteIdentityVault(exampleVault(), indexedDb);

    await expect(loadIdentityVault(indexedDb)).resolves.toBeUndefined();
  });

  test("a window that has not seen the newer vault can neither overwrite nor delete it", async () => {
    const seen = exampleVault();
    const newer = { ...exampleVault(), encryptedPrivateKey: "bmV3ZXI=" };
    await saveIdentityVault(seen, undefined, indexedDb);
    await saveIdentityVault(newer, seen, indexedDb);

    // One window still believes nothing is saved, another still holds the older vault.
    for (const stale of [undefined, seen]) {
      await expect(saveIdentityVault(exampleVault(), stale, indexedDb)).rejects.toBeInstanceOf(IdentityVaultConflictError);
      await expect(deleteIdentityVault(stale, indexedDb)).rejects.toBeInstanceOf(IdentityVaultConflictError);
    }

    await expect(loadIdentityVault(indexedDb)).resolves.toEqual(newer);
  });

  test("two windows replacing the same vault at once: exactly one succeeds", async () => {
    const seen = exampleVault();
    await saveIdentityVault(seen, undefined, indexedDb);

    const results = await Promise.allSettled(["b25lIHdpbmRvdw==", "b3RoZXIgd2luZG93"].map((encryptedPrivateKey) =>
      saveIdentityVault({ ...exampleVault(), encryptedPrivateKey }, seen, indexedDb)));

    expect(results.map((result) => result.status).sort()).toEqual(["fulfilled", "rejected"]);
    expect(results.find((result) => result.status === "rejected")?.reason).toBeInstanceOf(IdentityVaultConflictError);
  });
});

function exampleVault(): IdentityVault {
  return {
    version: 1,
    format: "openpgp-v4",
    kdf: {
      name: "PBKDF2",
      hash: "SHA-256",
      iterations: 600_000,
      salt: "MTIzNDU2Nzg5MDEyMzQ1Ng=="
    },
    wrapping: {
      name: "AES-GCM",
      keyLength: 256
    },
    fingerprint: "0".repeat(40),
    publicKeyArmored: "public-key",
    iv: "MTIzNDU2Nzg5MDEy",
    encryptedPrivateKey: "Zmlyc3Q="
  };
}
