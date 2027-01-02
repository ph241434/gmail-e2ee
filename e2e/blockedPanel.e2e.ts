// What happens when something else on the page blocks a panel. Other extensions do this in
// tabs they control: one blanks every foreign extension frame by giving it an empty srcdoc,
// another removes such frames. Gmail's editor is hidden while the compose panel is open, so it
// has to come back, and the user has to be told that it does not encrypt. A blocked reader
// has to say why the message is missing.
import type { Locator, Page } from "@playwright/test";
import { composeEncrypted, composeFrame, createIdentity, everythingThePageSaw, expect, openMail, test, viewerFrame, writeMessage } from "./fixtures";

const ME = "pavel@example.test";
const SECRET = "typed before the panel was blocked";
const PANEL = '[data-gmail-e2ee="compose"]';
const NOTICE = '[data-gmail-e2ee="blocked-notice"]';

const encryptButton = (mail: Page) => mail.getByRole("button", { name: "Encrypt with Gmail E2EE" });

type Block = (frame: HTMLIFrameElement) => void;

/** The ways of blocking a frame that extensions use, each done to the open panel by the page. */
const BLOCKS: Record<string, Block> = {
  "blanked with srcdoc": (frame) => frame.setAttribute("srcdoc", ""),
  "pointed at another page": (frame) => { frame.src = "about:blank"; },
  // Leaves no trace on the frame's element.
  "sent to another page through its window": (frame) => { frame.contentWindow!.location.href = "about:blank"; },
  "removed": (frame) => frame.remove()
};

async function expectEditorBack(mail: Page): Promise<void> {
  await expect(mail.locator(PANEL)).toHaveCount(0);
  await expect(mail.locator("#body")).toBeVisible();
  await expect(encryptButton(mail)).toBeVisible();
  await expect(mail.locator(NOTICE)).toHaveCount(1);
  await expect(mail.locator(NOTICE)).toBeVisible();
  await expect(mail.locator(NOTICE)).toContainText("not encrypted");
}

for (const [how, block] of Object.entries(BLOCKS)) {
  test(`a panel ${how} while writing gives Gmail's editor back and says why`, async ({ context, extensionId }) => {
    await createIdentity(context, extensionId, "Pavel", ME);
    const mail = await openMail(context, ME, [ME]);
    await encryptButton(mail).click();
    await writeMessage(composeFrame(mail), SECRET);
    await composeFrame(mail).locator("#compose-text").focus();
    await mail.locator(`${PANEL} iframe`).evaluate(block);

    await expectEditorBack(mail);
    await expect(mail.locator(NOTICE)).toContainText("another extension");
    // Someone still typing must not carry on in Gmail's editor, which saves drafts to Google.
    await expect(mail.locator(NOTICE)).toBeFocused();
    await mail.keyboard.type("still typing");
    expect(await mail.locator("#body").innerText()).toBe("");
    expect(await everythingThePageSaw(mail)).not.toContain(SECRET);

    // Once nothing blocks it any more, the same button opens a working panel.
    const armored = await composeEncrypted(mail, "sent after all");
    expect(armored).toMatch(/^-----BEGIN PGP MESSAGE-----[\s\S]+-----END PGP MESSAGE-----$/);
    await expect(mail.locator(NOTICE)).toHaveCount(0);
  });
}

test("a panel blanked the moment it opens is explained every time, without piling up", async ({ context, extensionId }) => {
  await createIdentity(context, extensionId, "Pavel", ME);
  const mail = await openMail(context, ME, [ME]);
  await mail.evaluate(() => new MutationObserver(() => {
    const frame = document.querySelector('iframe[src^="chrome-extension:"]:not([srcdoc])');
    frame?.setAttribute("srcdoc", "");
  }).observe(document.documentElement, { childList: true, subtree: true }));
  for (let attempt = 0; attempt < 3; attempt++) {
    await encryptButton(mail).click();
    await expectEditorBack(mail);
  }
});

test("a panel replaced by an imitation the moment it starts is noticed too", async ({ context, extensionId }) => {
  await createIdentity(context, extensionId, "Pavel", ME);
  const mail = await openMail(context, ME, [ME]);
  await mail.evaluate(() => window.addEventListener("message", (event) => {
    if (event.data?.type === "gmail-e2ee:ready") (event.source as Window).location.href = "about:blank";
  }));
  await encryptButton(mail).click();
  await expectEditorBack(mail);
  await expect(mail.locator(NOTICE)).toContainText("another extension");
});

test("a panel that never starts gives Gmail's editor back, without taking the cursor", async ({ context, extensionId }) => {
  await createIdentity(context, extensionId, "Pavel", ME);
  await context.addInitScript(() => {
    if (location.protocol !== "chrome-extension:" || location.pathname !== "/compose.html") return;
    // The panel's script stops before it can report that it is ready.
    window.ResizeObserver = class { constructor() { throw new Error("Stopped by the test."); } } as unknown as typeof ResizeObserver;
  });
  const mail = await openMail(context, ME, [ME]);
  await encryptButton(mail).click();
  await expect(mail.locator(PANEL)).toBeVisible();
  await mail.locator('[name="subjectbox"]').focus();
  await expectEditorBack(mail);
  await expect(mail.locator(NOTICE)).toContainText("did not open");
  await expect(mail.locator('[name="subjectbox"]')).toBeFocused();
});

test("closing the panel normally shows no notice, also after the time allowed for starting", async ({ context, extensionId }) => {
  await createIdentity(context, extensionId, "Pavel", ME);
  const mail = await openMail(context, ME, [ME]);
  await encryptButton(mail).click();
  await writeMessage(composeFrame(mail), "kept open");
  await mail.waitForTimeout(11_000);
  await expect(composeFrame(mail).locator("#compose-text")).toHaveValue("kept open");
  await expect(mail.locator(NOTICE)).toHaveCount(0);
  // With text in the box, the first click only asks whether to discard it.
  await composeFrame(mail).locator("#compose-cancel").click();
  await composeFrame(mail).locator("#compose-cancel").click();
  await expect(mail.locator(PANEL)).toHaveCount(0);
  await expect(mail.locator("#body")).toBeVisible();
  await mail.waitForTimeout(1_000);
  await expect(mail.locator(NOTICE)).toHaveCount(0);
});

const READER = '[data-gmail-e2ee="viewer"]';
const READ_TEXT = "only for the reader panel";

/** An email from the user to themselves, shown twice: the first one is the one that gets blocked. */
async function openTwoMessages(mail: Page): Promise<void> {
  const armored = await composeEncrypted(mail, READ_TEXT);
  await mail.evaluate(([sender, text]) => {
    const { showMessage } = window as unknown as { showMessage: (message: { sender: string; text: string }) => void };
    showMessage({ sender, text });
    showMessage({ sender, text });
  }, [ME, armored]);
}

async function expectReaderExplained(reader: Locator, text: string): Promise<void> {
  await expect(reader.locator("iframe")).toHaveCount(0);
  await expect(reader.locator(NOTICE)).toHaveCount(1);
  await expect(reader.locator(NOTICE)).toBeVisible();
  await expect(reader.locator(NOTICE)).toContainText(text);
  await expect(reader.locator(NOTICE)).toHaveAttribute("role", "status");
}

for (const [how, block] of Object.entries(BLOCKS)) {
  test(`a reader ${how} says why the message is missing, and the others stay open`, async ({ context, extensionId }) => {
    await createIdentity(context, extensionId, "Pavel", ME);
    const mail = await openMail(context, ME, [ME]);
    await openTwoMessages(mail);
    for (const index of [0, 1]) await expect(viewerFrame(mail, index).locator("#viewer-text")).toHaveText(READ_TEXT);
    await mail.locator('[name="subjectbox"]').focus();
    await mail.locator(`${READER} iframe`).first().evaluate(block);

    const blocked = mail.locator(READER).first();
    await expectReaderExplained(blocked, "another extension");
    // The user may be doing something else, so the notice leaves the cursor alone.
    await expect(mail.locator('[name="subjectbox"]')).toBeFocused();
    // The encrypted text can still be shown and hidden, for example to copy it elsewhere.
    const source = mail.locator('[data-gmail-e2ee="source"]').first();
    await expect(source).toBeHidden();
    await blocked.getByRole("button", { name: "Show encrypted text" }).click();
    await expect(source).toBeVisible();
    await expect(source).toContainText("BEGIN PGP MESSAGE");
    await blocked.getByRole("button", { name: "Hide encrypted text" }).click();
    await expect(source).toBeHidden();

    // The other message is untouched, and nothing opens the blocked one again by itself.
    await expect(viewerFrame(mail, 0).locator("#viewer-text")).toHaveText(READ_TEXT);
    await mail.evaluate(() => document.body.append("something else changed"));
    await mail.waitForTimeout(1_000);
    await expectReaderExplained(blocked, "another extension");
    await expect(mail.locator(READER)).toHaveCount(2);
    expect(await everythingThePageSaw(mail)).not.toContain(READ_TEXT);
  });
}

test("a reader whose whole panel was removed comes back as a notice", async ({ context, extensionId }) => {
  await createIdentity(context, extensionId, "Pavel", ME);
  const mail = await openMail(context, ME, [ME]);
  await openTwoMessages(mail);
  await expect(viewerFrame(mail, 0).locator("#viewer-text")).toHaveText(READ_TEXT);
  await mail.locator(READER).first().evaluate((reader) => reader.remove());
  await expect(mail.locator(READER)).toHaveCount(2);
  await expectReaderExplained(mail.locator(READER).first(), "another extension");
});

test("blocked readers still count towards the limit on one page", async ({ context, extensionId }) => {
  await createIdentity(context, extensionId, "Pavel", ME);
  const mail = await openMail(context, ME, [ME]);
  const armored = await composeEncrypted(mail, "x");
  await mail.evaluate((text) => {
    const removeAll = () => document.querySelectorAll('iframe[src^="chrome-extension:"]').forEach((frame) => frame.remove());
    new MutationObserver(removeAll).observe(document.documentElement, { childList: true, subtree: true });
    for (let count = 0; count < 120; count += 1) {
      const pre = document.createElement("pre");
      pre.textContent = text;
      document.querySelector("#thread")!.append(pre);
    }
  }, armored);
  await expect(mail.locator(`${READER} ${NOTICE}`)).toHaveCount(50);
  await mail.evaluate(() => document.body.append("something else changed"));
  await mail.waitForTimeout(1_500);
  await expect(mail.locator(READER)).toHaveCount(50);
});

test("a reader that never starts says so, and one that did start is left alone", async ({ context, extensionId }) => {
  await createIdentity(context, extensionId, "Pavel", ME);
  await context.addInitScript(() => {
    if (location.protocol !== "chrome-extension:" || location.pathname !== "/viewer.html") return;
    // Stops the first reader's script before it can report that it is ready, and only that one.
    if (localStorage.getItem("stopped-by-test")) return;
    localStorage.setItem("stopped-by-test", "yes");
    window.ResizeObserver = class { constructor() { throw new Error("Stopped by the test."); } } as unknown as typeof ResizeObserver;
  });
  const mail = await openMail(context, ME, [ME]);
  await openTwoMessages(mail);
  await expect(mail.locator(`${READER} iframe`)).toHaveCount(2);
  // Longer than for the compose panel: one email can open many readers at once.
  await mail.waitForTimeout(12_000);
  await expect(mail.locator(`${READER} iframe`)).toHaveCount(2);
  await expect(mail.locator(NOTICE)).toHaveCount(1, { timeout: 25_000 });
  await expectReaderExplained(mail.locator(READER).filter({ has: mail.locator(NOTICE) }), "did not open");
  await expect(mail.locator(`${READER} iframe`)).toHaveCount(1);
  await expect(viewerFrame(mail).locator("#viewer-text")).toHaveText(READ_TEXT);
  await mail.waitForTimeout(2_000);
  await expect(mail.locator(NOTICE)).toHaveCount(1);
});
