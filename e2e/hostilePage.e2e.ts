// What a hostile Gmail page could still do in the panels: hide a recipient, or take over the
// window where the vault passphrase is typed. Found by the adversarial review of 25 December 2026.
import type { FrameLocator, Page } from "@playwright/test";
import * as openpgp from "openpgp";
import {
  addContact, composeEncrypted, composeFrame, createIdentity, expect, FAKE_GMAIL, openMail, PASSPHRASE, test, viewerFrame, writeMessage
} from "./fixtures";

const ME = "pavel@example.test";
const BOB = "bob@example.test";
const MALLORY = "mallory@example.test";

async function newContact(manager: Page, email: string): Promise<openpgp.PrivateKey> {
  const { privateKey } = await openpgp.generateKey({ userIDs: [{ name: email.split("@")[0], email }], format: "object" });
  await addContact(manager, privateKey.toPublic().armor(), { verify: true });
  return privateKey;
}

/** The page answers the panel before the content script does: its listener was there first. */
async function suggestFirst(mail: Page, recipients: unknown[]): Promise<void> {
  await mail.addInitScript((recipients) => {
    window.addEventListener("message", (event) => {
      if (event.data?.type !== "gmail-e2ee:ready" || !document.querySelector('[data-gmail-e2ee="compose"]')) return;
      (window as unknown as { suggested: boolean }).suggested = true;
      (event.source as Window).postMessage({ type: "gmail-e2ee:compose", frameId: event.data.frameId, recipients }, "*");
    });
  }, recipients);
  await mail.reload();
}

const wasSuggested = (mail: Page) => mail.evaluate(() => (window as unknown as { suggested?: boolean }).suggested === true);

async function openPanel(mail: Page): Promise<FrameLocator> {
  await mail.getByRole("button", { name: "Encrypt with Gmail E2EE" }).click();
  const frame = composeFrame(mail);
  await writeMessage(frame, "for Bob only");
  return frame;
}

/** Who can open the encrypted message in the email. */
async function canRead(mail: Page, key: openpgp.PrivateKey): Promise<boolean> {
  await expect(mail.locator("#body")).toContainText("-----END PGP MESSAGE-----");
  const message = await openpgp.readMessage({ armoredMessage: (await mail.locator("#body").innerText()).trim() });
  const ids = message.getEncryptionKeyIDs().map((id) => id.toHex());
  return key.getKeyIDs().some((id) => ids.includes(id.toHex()));
}

test("one misled click cannot make the user sign an empty message", async ({ context, extensionId }) => {
  await createIdentity(context, extensionId, "Pavel", ME);
  const mail = await openMail(context, ME, [ME]);
  await mail.getByRole("button", { name: "Encrypt with Gmail E2EE" }).click();
  const frame = composeFrame(mail);
  await expect(frame.locator("#compose-recipients")).toHaveValue(ME);
  for (const text of ["", "  \n "]) {
    await writeMessage(frame, text);
    await frame.locator("#compose-encrypt").click();
    await expect(frame.locator("#compose-problems")).toHaveText("Write a message first.");
    await frame.locator("#compose-recipients").fill(ME);
    await expect(frame.locator("#compose-encrypt")).toBeEnabled();
  }
  expect(await mail.evaluate(() => JSON.stringify((window as unknown as { pageSaw: unknown }).pageSaw))).not.toContain("BEGIN PGP MESSAGE");
});

test("the page cannot hide a second recipient behind blanks in its suggestion", async ({ context, extensionId }) => {
  const manager = await createIdentity(context, extensionId, "Pavel", ME);
  const bob = await newContact(manager, BOB);
  await manager.reload();
  const mallory = await newContact(manager, MALLORY);
  const mail = await openMail(context, ME, [BOB]);
  await suggestFirst(mail, [`${BOB}${" ".repeat(280)},${MALLORY}`]);
  const frame = await openPanel(mail);
  expect(await wasSuggested(mail)).toBe(true);
  // Nothing is taken from such a list, and it was the page's only chance: a proper one is late now.
  await expect(frame.locator("#compose-recipients")).toHaveValue("");
  await mail.evaluate((email) => {
    const { contentWindow, src } = document.querySelector<HTMLIFrameElement>('[data-gmail-e2ee="compose"] iframe')!;
    contentWindow!.postMessage({ type: "gmail-e2ee:compose", frameId: new URL(src).hash.slice(1), recipients: [email] }, "*");
  }, MALLORY);
  await frame.locator("#compose-encrypt").click();
  await expect(frame.locator("#compose-problems")).toHaveText("Add at least one recipient.");
  await frame.locator("#compose-recipients").fill(BOB);
  await frame.locator("#compose-encrypt").click();
  expect(await canRead(mail, bob)).toBe(true);
  expect(await canRead(mail, mallory)).toBe(false);
});

/** Whether the address is drawn inside the panel's view, with nothing over it. */
const isInView = (frame: FrameLocator, email: string) => frame.locator("#compose-recipient-list").evaluate((list, email) => {
  const text = list.firstChild!;
  const range = document.createRange();
  const start = text.textContent!.indexOf(email);
  if (start < 0) return false;
  range.setStart(text, start);
  range.setEnd(text, start + email.length);
  return [...range.getClientRects()].every((box) => box.width > 0 && box.top >= 0 && box.bottom <= window.innerHeight &&
    box.left >= 0 && box.right <= window.innerWidth &&
    document.elementFromPoint(box.left + box.width / 2, box.top + box.height / 2) === list);
}, email);

test("the panel lists every recipient, also those that do not fit in the field", async ({ context, extensionId }) => {
  await createIdentity(context, extensionId, "Pavel", ME);
  const mail = await openMail(context, ME, [BOB]);
  // Proper addresses, as the page could also place in Gmail's own To field.
  const crowd = [BOB, ...Array.from({ length: 5 }, (_, index) => `colleague-number-${index}@example.test`), MALLORY];
  await suggestFirst(mail, crowd);
  const frame = await openPanel(mail);
  const [field, list, count] = ["#compose-recipients", "#compose-recipient-list", "#compose-recipient-count"].map((id) => frame.locator(id));
  await expect(field).toHaveValue(crowd.join(", "));
  // The field cannot show them all, which is what made the last one invisible.
  expect(await field.evaluate((input) => input.scrollWidth > input.clientWidth)).toBe(true);
  await expect(list).toHaveText(`Goes to ${crowd.join(", ")}`);
  for (const email of crowd) await expect.poll(() => isInView(frame, email), email).toBe(true);
  await expect(count).toHaveText("7 recipients");

  // The list follows every edit, and shows who a name really stands for.
  await field.fill(`"${BOB}" <${MALLORY}>`);
  await expect(list).toHaveText(`Goes to ${MALLORY}`);
  await expect(count).toHaveText("1 recipient");
  await field.fill("not an address");
  await expect(list).toHaveText("");
  await expect(count).toHaveText("");

  // With the most the app allows and little room, the number stays next to the buttons.
  await mail.evaluate(() => { document.querySelector<HTMLElement>(".message-area")!.style.height = "240px"; });
  await field.fill(Array.from({ length: 50 }, (_, index) => `colleague-number-${index}@example.test`).join(", "));
  await expect(count).toHaveText("50 recipients");
  for (const top of [0, 10_000]) {
    await frame.locator("body").evaluate((_body, top) => { document.documentElement.scrollTop = top; }, top);
    await expect.poll(() => count.evaluate((text) => {
      const box = text.getBoundingClientRect();
      return box.top >= 0 && box.bottom <= window.innerHeight && box.right <= window.innerWidth &&
        document.elementFromPoint(box.left + box.width / 2, box.top + box.height / 2) === text;
    })).toBe(true);
  }
});

test("the page cannot measure the recipients in the panel's height", async ({ context, extensionId }) => {
  await createIdentity(context, extensionId, "Pavel", ME);
  const mail = await openMail(context, ME, [BOB]);
  await mail.evaluate(() => {
    // As much room as the panel wants, so that only its own wish decides.
    document.querySelector<HTMLElement>(".message-area")!.style.height = "900px";
    const reports: number[] = [];
    Object.assign(window, { reports });
    window.addEventListener("message", (event) => { if (event.data?.type === "gmail-e2ee:resize") reports.push(event.data.height); });
  });
  const frame = await openPanel(mail);
  const [field, list, count] = ["#compose-recipients", "#compose-recipient-list", "#compose-recipient-count"].map((id) => frame.locator(id));
  await expect(list).toHaveText(`Goes to ${BOB}`);
  const lines = new Set<number>();
  for (const width of [560, 420, 330, 290, 260, 220]) {
    await mail.locator('[data-gmail-e2ee="compose"] iframe').evaluate((iframe, width) => { iframe.style.width = `${width}px`; }, width);
    // The width alone may change the height. What is typed from here on may not.
    await mail.waitForTimeout(200);
    await mail.evaluate(() => { (window as unknown as { reports: number[] }).reports.length = 0; });
    const typed = { [BOB]: "1 recipient", [`${BOB}, ${MALLORY}, someone.with.a.long.name@example.test`]: "3 recipients", "not an address": "" };
    for (const [text, recipients] of Object.entries(typed)) {
      await field.fill(text);
      await expect(count).toHaveText(recipients);
      lines.add(await list.evaluate((element) => Math.round(element.getBoundingClientRect().height)));
      await mail.waitForTimeout(100);
    }
    expect(await mail.evaluate(() => (window as unknown as { reports: number[] }).reports), `${width} pixels wide`).toEqual([]);
  }
  // The list did need a different number of lines.
  expect(lines.size).toBeGreaterThan(2);
});

test("the page cannot reach the unlock window, and the window unlocks the panels", async ({ context, extensionId }) => {
  const manager = await createIdentity(context, extensionId, "Pavel", ME);
  const mail = await openMail(context, ME, [ME]);
  await composeEncrypted(mail, "only after unlocking");
  await mail.locator("#send").click();
  const viewer = viewerFrame(mail);
  await expect(viewer.locator("#viewer-text")).toHaveText("only after unlocking");
  await manager.locator("#vault-action").click();
  await expect(viewer.locator("#viewer-unlock")).toBeVisible();

  const opened = context.waitForEvent("page");
  await viewer.locator("#viewer-unlock").click();
  const unlock = await opened;
  const address = `chrome-extension://${extensionId}/popup.html`;
  await expect.poll(() => unlock.url()).toBe(address);

  await mail.evaluate((fake) => { window.open("", "gmail-e2ee-unlock")!.location.href = fake; }, `${FAKE_GMAIL}?from=fake`);
  await mail.waitForTimeout(1_000);
  expect(unlock.url()).toBe(address);
  // Nothing else leads there either: it has no name to be found by, and no link to the frame.
  expect(await unlock.evaluate(() => ({ name: window.name, linked: window.opener !== null }))).toEqual({ name: "", linked: false });
  // A second click brings the same window forward instead of opening another.
  const before = context.pages().length;
  await viewer.locator("#viewer-unlock").click();
  await mail.waitForTimeout(500);
  expect(context.pages().length).toBe(before);
  await unlock.locator("#unlock-passphrase").fill(PASSPHRASE);
  await unlock.locator("#unlock").click();
  await expect(viewer.locator("#viewer-text")).toHaveText("only after unlocking");
});
