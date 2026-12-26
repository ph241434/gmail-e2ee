import { readFile } from "node:fs/promises";
import * as openpgp from "openpgp";
import { beforeAll, describe, expect, test } from "vitest";
import {
  createIdentityBackup,
  exportPrivateKey,
  IdentityBackupError,
  importPrivateKey,
  MAX_BACKUP_LENGTH,
  restoreIdentityBackup
} from "../src/pgp/identityBackup";
import {
  createIdentityVault,
  IdentityVaultPassphraseError,
  IdentityVaultUnlockError,
  rotateIdentityVault,
  unlockIdentityVault,
  type IdentityVault,
  type UnlockedIdentity
} from "../src/pgp/identityVault";
import { generateIdentityKey } from "../src/pgp/keys";
import { decryptMessage, encryptMessage } from "../src/pgp/message";
import { version1Backup } from "./version1Backup";

const PASSPHRASE = "backup test vault passphrase";
const EXPORT_PASSPHRASE = "export passphrase for gpg";

describe("identity backup and restore", () => {
  let vault: IdentityVault;
  let identity: UnlockedIdentity;

  beforeAll(async () => {
    const created = await createIdentityVault({ name: "Pavel", email: "pavel@example.test" }, PASSPHRASE);
    ({ vault, identity } = await rotateIdentityVault(created.vault, PASSPHRASE));
  });

  const backUp = () => createIdentityBackup(vault, PASSPHRASE, { contacts: [], revoked: [] });

  test("a backup shows nothing of the vault it seals", async () => {
    const backup = await backUp();
    expect(JSON.parse(backup)).toMatchObject({ type: "gmail-e2ee-identity-backup", version: 2 });
    expect(Object.keys(JSON.parse(backup)).sort()).toEqual(["iv", "kdf", "sealed", "type", "version", "wrapping"]);
    for (const hidden of ["PRIVATE KEY", "PUBLIC KEY", PASSPHRASE, vault.fingerprint, vault.encryptedPrivateKey]) {
      expect(backup).not.toContain(hidden);
    }
  });

  test("restoring returns the same identity, including retired keys", async () => {
    const restored = await restoreIdentityBackup(await backUp(), PASSPHRASE);
    expect(restored.vault).toEqual(vault);
    expect(restored.identity.publicKey.fingerprint).toBe(identity.publicKey.fingerprint);
    expect(restored.identity.retiredKeys).toHaveLength(1);
    const armored = await encryptMessage("Before the disk died", [], identity.privateKey);
    await expect(decryptMessage(armored, restored.identity.privateKey, [restored.identity.publicKey.key]))
      .resolves.toMatchObject({ text: "Before the disk died" });
  });

  test("a wrong passphrase makes no backup, and opens none", async () => {
    await expect(createIdentityBackup(vault, "not the right passphrase", { contacts: [], revoked: [] }))
      .rejects.toBeInstanceOf(IdentityVaultUnlockError);
    const backup = await backUp();
    for (const passphrase of ["not the right passphrase", "short", ""]) {
      await expect(restoreIdentityBackup(backup, passphrase)).rejects.toBeInstanceOf(IdentityVaultUnlockError);
    }
  });

  test("a change to any protected part of a backup is refused", async () => {
    const backup = JSON.parse(await backUp());
    const flip = (value: string, at: number) => `${value.slice(0, at)}${value[at] === "A" ? "B" : "A"}${value.slice(at + 1)}`;
    const { sealed, iv, kdf } = backup;
    for (const changed of [
      { ...backup, sealed: flip(sealed, 0) },
      { ...backup, sealed: flip(sealed, Math.floor(sealed.length / 2)) },
      { ...backup, sealed: flip(sealed, sealed.length - 8) },
      { ...backup, sealed: sealed.slice(0, -400) },
      { ...backup, iv: flip(iv, 0) },
      { ...backup, kdf: { ...kdf, salt: flip(kdf.salt, 0) } }
    ]) await expect(restoreIdentityBackup(JSON.stringify(changed), PASSPHRASE)).rejects.toBeInstanceOf(IdentityVaultUnlockError);
    for (const changed of [
      { ...backup, kdf: { ...kdf, iterations: 1 } },
      { ...backup, iv: "AAAA" },
      { ...backup, sealed: undefined },
      // Passing the file off as an old backup without contacts does not work either.
      { ...backup, version: 1 },
      { ...backup, version: 1, vault: { ...backup, version: 1, encryptedPrivateKey: sealed } }
    ]) await expect(restoreIdentityBackup(JSON.stringify(changed), PASSPHRASE)).rejects.toThrow("damaged or incomplete");
  });

  test("a version 1 backup still opens, and is known to hold no contacts", async () => {
    // Made by the code that wrote version 1, with a disposable identity that was rotated once.
    const saved = await readFile(new URL("./fixtures/identity-backup-v1.json", import.meta.url), "utf8");
    const restored = await restoreIdentityBackup(saved, "synthetic version 1 backup");
    expect(restored.identity.publicKey.primaryUser).toEqual({ name: "Vera One", email: "vera@example.test" });
    expect(restored.identity.retiredKeys).toHaveLength(1);
    expect(restored.contacts).toBeUndefined();
    expect(restored.exportedAt).toBeUndefined();
    await expect(restoreIdentityBackup(saved, "not the right passphrase")).rejects.toBeInstanceOf(IdentityVaultUnlockError);
    const smuggled = JSON.stringify({ ...JSON.parse(saved), contacts: { contacts: [], revoked: [] } });
    expect((await restoreIdentityBackup(smuggled, "synthetic version 1 backup")).contacts).toBeUndefined();
    const tampered = JSON.parse(version1Backup(vault));
    tampered.vault.encryptedPrivateKey = `${tampered.vault.encryptedPrivateKey.startsWith("A") ? "B" : "A"}${tampered.vault.encryptedPrivateKey.slice(1)}`;
    await expect(restoreIdentityBackup(JSON.stringify(tampered), PASSPHRASE)).rejects.toBeInstanceOf(IdentityVaultUnlockError);
  });

  test.each([
    ["not json", "not an identity backup"],
    [JSON.stringify({ type: "something-else", version: 1 }), "not an identity backup"],
    [JSON.stringify({ type: "gmail-e2ee-identity-backup", version: 3, vault: {} }), "newer version"],
    [JSON.stringify({ type: "gmail-e2ee-identity-backup", version: 1, vault: { version: 1 } }), "damaged or incomplete"],
    ["x".repeat(MAX_BACKUP_LENGTH + 1), "too large"]
  ])("rejects a file that is not a usable backup (%#)", async (text, message) => {
    await expect(restoreIdentityBackup(text, PASSPHRASE)).rejects.toThrow(message);
    await expect(restoreIdentityBackup(text, PASSPHRASE)).rejects.toBeInstanceOf(IdentityBackupError);
  });
});

describe("private key export and import", () => {
  let identity: UnlockedIdentity;

  beforeAll(async () => {
    identity = (await createIdentityVault({ name: "Pavel", email: "pavel@example.test" }, PASSPHRASE)).identity;
  });

  test("exports a passphrase-protected armored key and leaves the identity usable", async () => {
    const armored = await exportPrivateKey(identity, EXPORT_PASSPHRASE);
    expect(armored).toContain("BEGIN PGP PRIVATE KEY BLOCK");
    const locked = await openpgp.readPrivateKey({ armoredKey: armored });
    expect(locked.isDecrypted()).toBe(false);
    expect(locked.getFingerprint().toUpperCase()).toBe(identity.publicKey.fingerprint);
    await expect(openpgp.decryptKey({ privateKey: locked, passphrase: "wrong passphrase!" })).rejects.toThrow();
    expect(identity.privateKey.isDecrypted()).toBe(true);
    await expect(encryptMessage("still works", [], identity.privateKey)).resolves.toContain("BEGIN PGP MESSAGE");
  });

  test("never exports a salt or IV that GnuPG would store as text", async () => {
    // GnuPG fails with "Bad passphrase" on keys whose salt or IV looks like text; see exportPrivateKey.
    // Unfiltered, about one export in ten would trip this, so 30 exports make a regression very likely to show.
    const forcesHex = (data: Uint8Array) => data[0] === 0 || data[0] >= 0x80 ||
      data.some((byte) => (byte < 0x20 && ![8, 9, 10, 11, 12, 13].includes(byte)) || (byte >= 0x7f && byte <= 0xa0));
    for (let round = 0; round < 30; round += 1) {
      const locked = await openpgp.readPrivateKey({ armoredKey: await exportPrivateKey(identity, EXPORT_PASSPHRASE) });
      for (const { keyPacket } of locked.getKeys()) {
        const { iv, s2k } = keyPacket as unknown as { iv: Uint8Array; s2k: { salt: Uint8Array } };
        expect(forcesHex(iv)).toBe(true);
        expect(forcesHex(s2k.salt)).toBe(true);
      }
    }
  }, 60_000);

  test("requires a real export passphrase", async () => {
    await expect(exportPrivateKey(identity, "short")).rejects.toBeInstanceOf(IdentityBackupError);
  });

  test("an exported key imports into a new vault as the same identity", async () => {
    const armored = await exportPrivateKey(identity, EXPORT_PASSPHRASE);
    const imported = await importPrivateKey(armored, EXPORT_PASSPHRASE, "a different vault passphrase");
    expect(imported.identity.publicKey.fingerprint).toBe(identity.publicKey.fingerprint);
    expect(imported.identity.publicKey.primaryUser).toEqual({ name: "Pavel", email: "pavel@example.test" });
    const mail = await encryptMessage("Across devices", [], identity.privateKey);
    const unlocked = await unlockIdentityVault(imported.vault, "a different vault passphrase");
    await expect(decryptMessage(mail, unlocked.privateKey, [unlocked.publicKey.key])).resolves.toMatchObject({ text: "Across devices" });
  });

  test("imports an unprotected key and seals it", async () => {
    const key = await generateIdentityKey({ name: "Alice", email: "alice@example.test" });
    const { vault } = await importPrivateKey(key.armor(), "", PASSPHRASE);
    expect(JSON.stringify(vault)).not.toContain("PRIVATE KEY");
    expect(vault.fingerprint).toBe(key.getFingerprint().toUpperCase());
  });

  test("refuses a wrong key passphrase, a public key, garbage, and a weak vault passphrase", async () => {
    const armored = await exportPrivateKey(identity, EXPORT_PASSPHRASE);
    await expect(importPrivateKey(armored, "the wrong key passphrase", PASSPHRASE)).rejects.toThrow("own passphrase is wrong");
    await expect(importPrivateKey(identity.publicKey.armoredKey, "", PASSPHRASE)).rejects.toThrow("valid armored OpenPGP private key");
    await expect(importPrivateKey("garbage", "", PASSPHRASE)).rejects.toBeInstanceOf(IdentityBackupError);
    await expect(importPrivateKey(armored, EXPORT_PASSPHRASE, "short")).rejects.toBeInstanceOf(IdentityVaultPassphraseError);
  });

  test("refuses keys this app cannot use: v6 keys and revoked keys", async () => {
    const v6 = await openpgp.generateKey({
      userIDs: [{ name: "Six", email: "six@example.test" }], type: "curve25519", format: "armored", config: { v6Keys: true }
    });
    await expect(importPrivateKey(v6.privateKey, "", PASSPHRASE)).rejects.toThrow("version 4");
    const revoked = await openpgp.revokeKey({
      key: await generateIdentityKey({ name: "Old", email: "old@example.test" }), format: "armored"
    });
    await expect(importPrivateKey(revoked.privateKey, "", PASSPHRASE)).rejects.toThrow("revoked");
  });
});
