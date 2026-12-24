import type { Page } from "@playwright/test";
import { composeFrame, createIdentity, expect, openMail, test, viewerFrame, writeMessage } from "./fixtures";

// Layout problems found when the extension was first run in real Gmail. The stand-in page
// copies the two Gmail traits behind them: a fixed-height message area that clips its
// content, and a "Help me write" hint laid over the top of that area.

const OWN = "pavel@example.test";
const LONG_TEXT = Array.from({ length: 40 }, (_, line) => `Line ${line + 1} of a long message.`).join("\n");

function iframeBox(page: Page, kind: "compose" | "viewer") {
  return page.evaluate((selector) => {
    const iframe = document.querySelector<HTMLIFrameElement>(selector)!;
    const area = iframe.closest(".message-area");
    return {
      height: iframe.getBoundingClientRect().height,
      bottom: iframe.getBoundingClientRect().bottom,
      areaBottom: area?.getBoundingClientRect().bottom ?? Number.POSITIVE_INFINITY
    };
  }, `[data-gmail-e2ee="${kind}"] iframe`);
}

test("when Gmail leaves too little room, the panel scrolls and its buttons stay visible", async ({ context, extensionId }) => {
  await createIdentity(context, extensionId, "Pavel Test", OWN);
  const mail = await openMail(context, OWN, [OWN]);
  // Less room than the panel needs, as in a short browser window.
  await mail.evaluate(() => { document.querySelector<HTMLElement>(".message-area")!.style.height = "170px"; });
  // Record every height the panel is given, including ones replaced before the next paint.
  await mail.evaluate(() => {
    const heights: number[] = [];
    (window as unknown as { panelHeights: number[] }).panelHeights = heights;
    const read = (style: string | null) => Number(/height:\s*(\d+)px/.exec(style ?? "")?.[1] ?? Number.NaN);
    new MutationObserver((records) => {
      for (const record of records) {
        const target = record.target as Element;
        if (!target.matches('[data-gmail-e2ee="compose"] iframe')) continue;
        heights.push(read(record.oldValue), read(target.getAttribute("style")));
      }
    }).observe(document.body, { subtree: true, attributes: true, attributeFilter: ["style"], attributeOldValue: true });
  });
  await mail.getByRole("button", { name: "Encrypt with Gmail E2EE" }).click();
  const frame = composeFrame(mail);
  await writeMessage(frame, LONG_TEXT);

  // The panel stops at the bottom of the clipped area instead of running past it. It starts
  // out small and would fit then too, so first it must have been given its real height...
  await expect.poll(async () => {
    const box = await iframeBox(mail, "compose");
    return box.height >= 140 && box.bottom <= box.areaBottom;
  }).toBe(true);
  // ...and is never set taller than that, even for a moment. Each such resize reflows the
  // panel's page, and in real Gmail that fed a loop that made the panel jump for seconds.
  const settled = (await iframeBox(mail, "compose")).height;
  const heights = await mail.evaluate(() => (window as unknown as { panelHeights: number[] }).panelHeights);
  expect(heights.filter((height) => height > settled + 1)).toEqual([]);
  expect(settled).toBeGreaterThanOrEqual(140);
  // The panel really is short of room here, so it scrolls inside itself...
  expect(await frame.locator("body").evaluate(() => document.documentElement.scrollHeight > window.innerHeight)).toBe(true);
  // ...and its buttons are still within view.
  for (const id of ["#compose-encrypt", "#compose-cancel"]) {
    expect(await frame.locator(id).evaluate((button) => button.getBoundingClientRect().bottom <= window.innerHeight)).toBe(true);
  }

  // Giving the compose window more room (as Gmail's full-screen button does) lets the panel
  // grow to its full height, so it no longer needs to scroll.
  await mail.evaluate(() => { document.querySelector<HTMLElement>(".message-area")!.style.height = "700px"; });
  await expect.poll(() => frame.locator("body").evaluate(() => document.documentElement.scrollHeight <= window.innerHeight)).toBe(true);
  expect((await iframeBox(mail, "compose")).height).toBeGreaterThan(settled);

  await frame.locator("#compose-encrypt").click();
  await expect(mail.locator("#body")).toContainText("-----END PGP MESSAGE-----");
});

test("in a normal-size Gmail compose window, the whole panel fits without scrolling", async ({ context, extensionId }) => {
  await createIdentity(context, extensionId, "Pavel Test", OWN);
  const mail = await openMail(context, OWN, [OWN]);
  // Real Gmail's default compose window left the panel about 220 pixels.
  await mail.evaluate(() => { document.querySelector<HTMLElement>(".message-area")!.style.height = "240px"; });
  await mail.getByRole("button", { name: "Encrypt with Gmail E2EE" }).click();
  const frame = composeFrame(mail);
  await expect(frame.locator("#compose-text")).toBeVisible();
  // Wait until the panel has been sized to its content.
  await expect.poll(() => frame.locator("body").evaluate(() => document.documentElement.scrollHeight <= window.innerHeight)).toBe(true);
  const box = await iframeBox(mail, "compose");
  expect(box.bottom).toBeLessThanOrEqual(box.areaBottom);

  const layout = await frame.locator("body").evaluate(() => {
    const box = (id: string) => document.getElementById(id)!.getBoundingClientRect();
    return {
      overflow: document.documentElement.scrollHeight - window.innerHeight,
      messageBottom: box("compose-text").bottom,
      buttonsTop: Math.min(box("compose-encrypt").top, box("compose-cancel").top),
      messageHeight: box("compose-text").height
    };
  });
  expect(layout.overflow).toBeLessThanOrEqual(0);
  // The message box is fully above the buttons, not hidden behind them.
  expect(layout.messageBottom).toBeLessThanOrEqual(layout.buttonsTop);
  expect(layout.messageHeight).toBeGreaterThanOrEqual(60);
});

test("the Encrypt button sits above Gmail's hint text, not under it", async ({ context, extensionId }) => {
  await createIdentity(context, extensionId, "Pavel Test", OWN);
  const mail = await openMail(context, OWN, [OWN]);
  const button = mail.getByRole("button", { name: "Encrypt with Gmail E2EE" });
  await expect(button).toBeVisible();
  // The hint ignores the mouse, as Gmail's does, so a click would reach the button either
  // way. What matters is what is drawn on top. Let the hint take hit-testing for a moment,
  // and see whether it, or the button row, is the topmost element where both sit.
  const drawnOnTop = await mail.evaluate(() => {
    const hint = document.querySelector<HTMLElement>(".write-hint")!;
    const toolbar = document.querySelector('[data-gmail-e2ee="toolbar"]')!;
    const button = toolbar.querySelector("button")!.getBoundingClientRect();
    const hintBox = hint.getBoundingClientRect();
    // A point inside both the hint and the button.
    const x = Math.max(button.left, hintBox.left) + 2;
    const y = (Math.max(button.top, hintBox.top) + Math.min(button.bottom, hintBox.bottom)) / 2;
    hint.style.pointerEvents = "auto";
    const top = document.elementFromPoint(x, y);
    hint.style.pointerEvents = "none";
    return top === hint ? "hint" : toolbar.contains(top) ? "button" : "something else";
  });
  expect(drawnOnTop).toBe("button");
  // And a click on the button still reaches it.
  const clickable = await button.evaluate((element) => {
    const rect = element.getBoundingClientRect();
    return document.elementFromPoint(rect.left + rect.width / 2, rect.top + rect.height / 2) === element;
  });
  expect(clickable).toBe(true);
});

test("the reader panel shrinks when its content gets shorter", async ({ context, extensionId }) => {
  await createIdentity(context, extensionId, "Pavel Test", OWN);
  const mail = await openMail(context, OWN, [OWN]);
  await mail.getByRole("button", { name: "Encrypt with Gmail E2EE" }).click();
  await writeMessage(composeFrame(mail), LONG_TEXT);
  await composeFrame(mail).locator("#compose-encrypt").click();
  await expect(mail.locator("#body")).toContainText("-----END PGP MESSAGE-----");
  await mail.locator("#send").click();

  const viewer = viewerFrame(mail);
  await expect(viewer.locator("#viewer-text")).toContainText("Line 40 of a long message.");
  await expect.poll(async () => (await iframeBox(mail, "viewer")).height).toBeGreaterThan(400);
  const unlockedHeight = (await iframeBox(mail, "viewer")).height;

  const popup = await context.newPage();
  await popup.goto(`chrome-extension://${extensionId}/popup.html`);
  await popup.locator("#lock").click();
  await expect(viewer.locator("#viewer-status")).toHaveText("Encrypted message. Unlock Gmail E2EE to read it.");
  // Locked, the panel holds one line and a button, so it must be far shorter than before.
  await expect.poll(async () => (await iframeBox(mail, "viewer")).height).toBeLessThan(unlockedHeight / 3);
  const contentHeight = await viewer.locator("main").evaluate((main) => main.getBoundingClientRect().height);
  expect((await iframeBox(mail, "viewer")).height).toBeLessThanOrEqual(Math.max(60, contentHeight) + 2);
});
