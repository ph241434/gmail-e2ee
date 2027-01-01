// The package people download, loaded into Chromium as they would load it: that it works
// under its fixed ID, takes over an identity from a copy built from the code, and keeps
// everything when it is updated from another folder.
import { chromium, type BrowserContext, type Page } from "@playwright/test";
import { cp, mkdtemp, readFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { generateIdentityKey } from "../src/pgp/keys";
import { addContact, createIdentity, expect, PASSPHRASE, test } from "./fixtures";

const PACKAGE = resolve(dirname(fileURLToPath(import.meta.url)), "..", "dist-package", "gmail-e2ee");
const ALICE = { name: "Alice", email: "alice@example.test" };

async function launch(profile: string, extension: string): Promise<{ context: BrowserContext; extensionId: string }> {
  const context = await chromium.launchPersistentContext(profile, {
    channel: "chromium",
    args: [`--disable-extensions-except=${extension}`, `--load-extension=${extension}`]
  });
  const background = context.serviceWorkers()[0] ?? await context.waitForEvent("serviceworker");
  return { context, extensionId: new URL(background.url()).host };
}

async function openManager(context: BrowserContext, extensionId: string): Promise<Page> {
  const url = `chrome-extension://${extensionId}/options.html`;
  // Installing opens the key manager by itself; a second tab opened at that moment races it.
  await expect.poll(() => context.pages().some((page) => page.url() === url), { timeout: 5_000 }).toBe(true).catch(() => undefined);
  const page = context.pages().find((open) => open.url() === url) ?? await context.newPage();
  if (page.url() !== url) await page.goto(url);
  await expect(page.locator("#app")).toHaveAttribute("aria-busy", "false");
  // Open every section, so that the test does not depend on which of them start closed.
  await page.locator("details").evaluateAll((all) => { for (const details of all) (details as HTMLDetailsElement).open = true; });
  return page;
}

test("the package takes over an identity and contacts from another copy, and keeps them when updated", async ({ user }) => {
  const old = await createIdentity(user.context, user.extensionId, "Pavel", "pavel@example.test");
  await addContact(old, (await generateIdentityKey(ALICE)).toPublic().armor(), { verify: true });
  const fingerprint = await old.locator("#identity-fingerprint").textContent();
  await old.locator("#backup-options").evaluate((details: HTMLDetailsElement) => { details.open = true; });
  await old.locator("#backup-passphrase").fill(PASSPHRASE);
  const download = old.waitForEvent("download");
  await old.locator("#download-backup").click();
  const backup = await readFile(await (await download).path());

  const work = await mkdtemp(join(tmpdir(), "gmail-e2ee-package-"));
  const profile = join(work, "profile");
  try {
    const first = await launch(profile, PACKAGE);
    expect(first.extensionId).not.toBe(user.extensionId);
    try {
      const manager = await openManager(first.context, first.extensionId);
      await manager.locator("#restore-file").setInputFiles({ name: "backup.json", mimeType: "application/json", buffer: backup });
      await manager.locator("#restore-passphrase").fill(PASSPHRASE);
      await manager.locator("#restore-backup").click();
      await expect(manager.locator("#vault-confirmation[open] #confirmation-title")).toHaveText("Restore contacts too?");
      await manager.locator("#confirm-vault-action").click();
      await expect(manager.locator("#operation-status")).toHaveText("Backup restored and unlocked. 1 contact added.");
      await expect(manager.locator("#identity-fingerprint")).toHaveText(fingerprint!);
      await manager.locator("#recipient-contact").selectOption({ label: `Alice (${ALICE.email})` });
      await expect(manager.locator("#recipient-trust-status")).toHaveText("Verified contact");
    } finally {
      await first.context.close();
    }

    // The next version, unzipped somewhere else.
    const updated = join(work, "newer copy");
    await cp(PACKAGE, updated, { recursive: true });
    const second = await launch(profile, updated);
    try {
      expect(second.extensionId).toBe(first.extensionId);
      const manager = await openManager(second.context, second.extensionId);
      await manager.locator("#vault-passphrase").fill(PASSPHRASE);
      await manager.locator("#vault-action").click();
      await expect(manager.locator("#vault-status")).toHaveText("Vault unlocked");
      await expect(manager.locator("#identity-fingerprint")).toHaveText(fingerprint!);
      await expect(manager.locator("#recipient-contact option")).toContainText(["Unsaved key", `Alice (${ALICE.email})`]);
    } finally {
      await second.context.close();
    }
  } finally {
    await rm(work, { recursive: true, force: true });
  }
});
