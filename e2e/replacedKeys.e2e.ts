// The policy for replaced and outdated keys, as the user meets it in Gmail and in the key manager.
// The rules themselves are covered in tests/replacedKeys.test.ts and tests/outdatedKeys.test.ts.
import type { Page } from "@playwright/test";
import * as openpgp from "openpgp";
import {
  addContact, composeEncrypted, createIdentity, everythingThePageSaw, expect, openMail, ownPublicKey, PASSPHRASE, test, viewerFrame
} from "./fixtures";

const ME = "pavel@example.test";
const ALICE = { name: "Alice", email: "alice@example.test" };

const newKey = async () =>
  (await openpgp.generateKey({ userIDs: [ALICE], type: "ecc", curve: "curve25519Legacy", format: "object" })).privateKey;
const armorOf = (key: openpgp.PrivateKey) => key.toPublic().armor();
const show = (mail: Page, sender: string, text: string) =>
  mail.evaluate(([sender, text]) => (window as any).showMessage({ sender, text }), [sender, text]);

async function writeAs(key: openpgp.PrivateKey, reader: string, text: string): Promise<string> {
  return await openpgp.encrypt({
    message: await openpgp.createMessage({ text }), encryptionKeys: await openpgp.readKey({ armoredKey: reader }), signingKeys: key
  }) as string;
}

/** Loads a new key for the contact on the "Encrypt to" card and verifies it. */
async function replaceContactKey(manager: Page, key: openpgp.PrivateKey): Promise<void> {
  await manager.locator("#recipient-public-key").fill(armorOf(key));
  await manager.locator("#import-recipient-key").click();
  await expect(manager.locator("#recipient-trust-status")).toHaveText("Key changed");
  await manager.locator("#verify-recipient-key").click();
  await expect(manager.locator("#operation-status")).toHaveText("Contact fingerprint verified and saved.");
}

test("the reader refuses new mail signed with a replaced key, and keeps earlier mail readable", async ({ context, extensionId }) => {
  const manager = await createIdentity(context, extensionId, "Pavel", ME);
  const own = await ownPublicKey(manager);
  const [oldKey, currentKey] = await Promise.all([newKey(), newKey()]);
  await addContact(manager, armorOf(oldKey), { verify: true });
  const [seen, forged] = await Promise.all([writeAs(oldKey, own, "read in time"), writeAs(oldKey, own, "pay the thief")]);

  const mail = await openMail(context, ME);
  await show(mail, ALICE.email, seen);
  const earlier = viewerFrame(mail, 0);
  await expect(earlier.locator("#viewer-text")).toHaveText("read in time");
  await expect(earlier.locator("#viewer-status")).toHaveAttribute("data-mode", "ok");

  // The open message follows the change without a reload, and loses the look of a verified one.
  await replaceContactKey(manager, currentKey);
  await expect(earlier.locator("#viewer-status")).toContainText("Earlier message.");
  await expect(earlier.locator("#viewer-status")).toContainText("previous key that has since been replaced");
  await expect(earlier.locator("#viewer-status")).toHaveAttribute("data-mode", "info");
  await expect(earlier.locator("#viewer-text")).toHaveText("read in time");

  await show(mail, ALICE.email, forged);
  const refused = viewerFrame(mail, 1);
  await expect(refused.locator("#viewer-status")).toHaveText("Not shown: signed with a key that has been replaced.");
  await expect(refused.locator("#viewer-status")).toHaveAttribute("data-mode", "error");
  await expect(refused.locator("#viewer-warning")).toContainText("Security warning:");
  await expect(refused.locator("#viewer-warning")).toContainText(`Alice <${ALICE.email}> has replaced`);
  await expect(refused.locator("#viewer-warning")).toContainText("Ask for it to be sent again, signed with their current key");
  await expect(refused.locator("#viewer-text")).toBeHidden();
  expect(await refused.locator("body").textContent()).not.toContain("pay the thief");
  expect(await everythingThePageSaw(mail)).not.toContain("pay the thief");

  // Both answers survive closing Gmail, and mail signed with the current key is simply verified.
  await mail.close();
  const later = await openMail(context, ME);
  for (const message of [seen, forged, await writeAs(currentKey, own, "from the new key")]) await show(later, ALICE.email, message);
  await expect(viewerFrame(later, 0).locator("#viewer-text")).toHaveText("read in time");
  await expect(viewerFrame(later, 1).locator("#viewer-warning")).toContainText("Security warning:");
  await expect(viewerFrame(later, 2).locator("#viewer-status")).toHaveText(`Decrypted. Signed by Alice <${ALICE.email}> (verified contact).`);
});

test("the key manager refuses it too, also when the replaced key is loaded as an unsaved one", async ({ context, extensionId }) => {
  const manager = await createIdentity(context, extensionId, "Pavel", ME);
  const own = await ownPublicKey(manager);
  const [oldKey, currentKey] = await Promise.all([newKey(), newKey()]);
  await addContact(manager, armorOf(oldKey), { verify: true });
  const [seen, forged] = await Promise.all([writeAs(oldKey, own, "read in time"), writeAs(oldKey, own, "pay the thief")]);
  const decrypt = async (armored: string) => {
    await manager.locator("#encrypted-package").fill(armored);
    await manager.locator("#decrypt").click();
  };
  const [output, status] = [manager.locator("#decrypted-message"), manager.locator("#operation-status")];

  await manager.locator("#package-details > summary").click();
  await manager.locator("#sender-contact").selectOption({ index: 1 });
  await expect(manager.locator("#sender-trust-status")).toHaveText("Verified contact");
  await decrypt(seen);
  await expect(output).toHaveText("read in time");
  await replaceContactKey(manager, currentKey);
  await expect(manager.locator("#sender-trust-status")).toHaveText("Verified contact");

  await decrypt(forged);
  await expect(status).toContainText("Security warning:");
  await expect(output).toHaveText("Decryption failed");
  await decrypt(seen);
  await expect(output).toHaveText("read in time");
  await expect(status).toContainText("Earlier message.");

  // Verifying the replaced key for this session does not turn it back into a current one.
  await manager.locator("#sender-contact").selectOption({ label: "Unsaved key" });
  await expect(status).toHaveText("Using an unsaved public key.");
  await manager.locator("#sender-key-details > summary").click();
  await manager.locator("#sender-public-key").fill(armorOf(oldKey));
  await manager.locator("#import-sender-key").click();
  await expect(status).toContainText("imported");
  await manager.locator("#verify-sender-key").click();
  await expect(manager.locator("#sender-trust-status")).toHaveText("Verified this session");
  await decrypt(forged);
  await expect(status).toContainText("Security warning:");
  await expect(output).toHaveText("Decryption failed");
});

test("a backdated message signed with a subkey the contact no longer uses is refused everywhere", async ({ context, extensionId }) => {
  const daysAgo = (days: number) => new Date(Date.now() - days * 86_400_000);
  const manager = await createIdentity(context, extensionId, "Pavel", ME);
  const own = await openpgp.readKey({ armoredKey: await ownPublicKey(manager) });
  // As other OpenPGP programs make them: a subkey signs, and the owner replaces it now and then.
  const { privateKey: old } = await openpgp.generateKey({ userIDs: [ALICE], date: daysAgo(30), subkeys: [{ sign: true }, {}], format: "object" });
  let updated = await openpgp.readPrivateKey({ binaryKey: old.write() });
  for (const [index, subkey] of updated.subkeys.entries()) {
    const flag = openpgp.enums.reasonForRevocation.keySuperseded;
    updated.subkeys[index] = await (subkey as any).revoke(updated.keyPacket, { flag }, new Date(), openpgp.config);
  }
  for (const sign of [true, false]) updated = await updated.addSubkey({ sign });
  const write = async (key: openpgp.PrivateKey, text: string, date?: Date) => openpgp.encrypt({
    message: await openpgp.sign({ message: await openpgp.createMessage({ text }), signingKeys: key, date, format: "object" }), encryptionKeys: own
  });
  const [seen, forged] = await Promise.all([write(old, "read in time", daysAgo(1)), write(old, "pay the thief", daysAgo(10))]);

  await addContact(manager, armorOf(old), { verify: true });
  const mail = await openMail(context, ME);
  await show(mail, ALICE.email, seen);
  const earlier = viewerFrame(mail, 0);
  await expect(earlier.locator("#viewer-status")).toHaveText(`Decrypted. Signed by Alice <${ALICE.email}> (verified contact).`);

  // The same key with new subkeys: nothing to verify again, and the open message follows at once.
  await manager.locator("#recipient-public-key").fill(armorOf(updated));
  await manager.locator("#import-recipient-key").click();
  await expect(earlier.locator("#viewer-status")).toContainText("Earlier message.");
  await expect(manager.locator("#recipient-trust-status")).toHaveText("Verified contact");
  await expect(earlier.locator("#viewer-status")).toContainText("with a key that is no longer valid");
  await expect(earlier.locator("#viewer-status")).toHaveAttribute("data-mode", "info");
  await expect(earlier.locator("#viewer-text")).toHaveText("read in time");

  await show(mail, ALICE.email, forged);
  const refused = viewerFrame(mail, 1);
  await expect(refused.locator("#viewer-status")).toHaveText("Not shown: signed with a key that is no longer valid.");
  await expect(refused.locator("#viewer-status")).toHaveAttribute("data-mode", "error");
  await expect(refused.locator("#viewer-warning")).toContainText("Security warning:");
  await expect(refused.locator("#viewer-warning")).toContainText(`Alice <${ALICE.email}>`);
  await expect(refused.locator("#viewer-text")).toBeHidden();
  expect(await refused.locator("body").textContent()).not.toContain("pay the thief");
  expect(await everythingThePageSaw(mail)).not.toContain("pay the thief");

  await show(mail, ALICE.email, await write(updated, "from the new subkey"));
  await expect(viewerFrame(mail, 2).locator("#viewer-status")).toHaveText(`Decrypted. Signed by Alice <${ALICE.email}> (verified contact).`);

  await manager.locator("#package-details > summary").click();
  await manager.locator("#sender-contact").selectOption({ index: 1 });
  await expect(manager.locator("#sender-trust-status")).toHaveText("Verified contact");
  await manager.locator("#encrypted-package").fill(forged);
  await manager.locator("#decrypt").click();
  await expect(manager.locator("#operation-status")).toContainText("Security warning:");
  await expect(manager.locator("#decrypted-message")).toHaveText("Decryption failed");
});

test("mail the user sent stays readable after they replace their key, even if never opened before", async ({ context, extensionId }) => {
  const manager = await createIdentity(context, extensionId, "Pavel", ME);
  const sent = await composeEncrypted(await openMail(context, ME, [ME]), "my own words");
  await manager.locator("#advanced-key-options > summary").click();
  await manager.locator("#rotate-passphrase").fill(PASSPHRASE);
  await manager.locator("#rotate-key").click();
  await manager.locator("#confirm-vault-action").click();
  await expect(manager.locator("#operation-status")).toContainText("Key rotated");

  const mail = await openMail(context, ME);
  await show(mail, ME, sent);
  await expect(viewerFrame(mail).locator("#viewer-text")).toHaveText("my own words");
  await expect(viewerFrame(mail).locator("#viewer-status")).toContainText("Earlier message. Signed by you with a previous key");
});
