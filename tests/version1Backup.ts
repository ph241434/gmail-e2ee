import type { IdentityVault } from "../src/pgp/identityVault";

/** A backup as version 1 wrote it: the sealed vault in the open, and no contacts. */
export function version1Backup(vault: IdentityVault): string {
  return JSON.stringify({ type: "gmail-e2ee-identity-backup", version: 1, exportedAt: "2026-12-24T10:00:00.000Z", vault }, null, 2);
}
