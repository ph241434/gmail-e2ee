// What happens when something else on the page blocks the compose panel. Other extensions do
// this in tabs they control: one blanks every foreign extension frame by giving it an empty
// srcdoc, another removes such frames. Gmail's editor is hidden while the panel is open, so
// it has to come back, and the user has to be told that it does not encrypt.
import type { Page } from "@playwright/test";
import { composeEncrypted, composeFrame, createIdentity, everythingThePageSaw, expect, openMail, test, writeMessage } from "./fixtures";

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
