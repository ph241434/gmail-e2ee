import type { Locator, Page } from "@playwright/test";
import { composeEncrypted, composeFrame, createIdentity, expect, openMail, test, viewerFrame, writeMessage } from "./fixtures";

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

/**
 * Lays the compose window out as measured in real Gmail on 24 December 2026: 486 pixels high
 * and scrolling as a whole, with a message area that clips its content, and a bar for
 * formatting and sending that is pinned to the bottom, over whatever is underneath.
 */
async function pinBottomBar(page: Page): Promise<void> {
  await page.evaluate(() => {
    const compose = document.querySelector<HTMLElement>(".compose")!;
    compose.style.cssText = "position:fixed;top:120px;left:40px;width:560px;height:486px;box-sizing:border-box;margin:0;padding:0;overflow-y:auto;background:#fff;";
    document.querySelector<HTMLElement>("#to-chips")!.style.cssText = "height:39px;";
    document.querySelector<HTMLElement>('[name="subjectbox"]')!.style.cssText = "display:block;height:41px;box-sizing:border-box;";
    document.querySelector<HTMLElement>(".message-area")!.style.cssText = "height:290px;overflow:hidden;";
    document.querySelector<HTMLElement>("#send")!.remove();
    const place = document.createElement("div");
    place.style.height = "116px";
    const bar = document.createElement("div");
    bar.id = "pinned-bar";
    bar.textContent = "Sans Serif | B I U | Send";
    bar.style.cssText = "position:fixed;top:490px;left:40px;width:545px;height:116px;background:#eee;";
    place.append(bar);
    document.querySelector("#compose-form")!.append(place);
  });
}

/** Opens the CC and BCC rows, which push the message down but not the pinned bar. */
const openCopyRows = (page: Page) => page.evaluate(() => {
  for (const label of ["Cc", "Bcc"]) {
    const row = document.createElement("div");
    row.textContent = label;
    row.style.height = "39px";
    document.querySelector("#to-chips")!.after(row);
  }
});

const barTop = (page: Page) => page.locator("#pinned-bar").evaluate((bar) => bar.getBoundingClientRect().top);

/** Refused because of an unknown recipient, which adds a line to the panel. */
async function getRefused(page: Page): Promise<void> {
  const frame = composeFrame(page);
  // Wait for the suggested recipient first, or it can arrive while the test types another.
  await expect(frame.locator("#compose-recipients")).toHaveValue(OWN);
  await writeMessage(frame, "kept after the refusal");
  await frame.locator("#compose-recipients").fill("stranger@example.test");
  await frame.locator("#compose-encrypt").click();
  await expect(frame.locator("#compose-problems li")).toHaveCount(1);
}

/** Whether an element inside the panel can be seen: within the panel's view, with nothing on top of it. */
const isInView = (element: Locator) => element.evaluate((target) => {
  const box = target.getBoundingClientRect();
  const hit = document.elementFromPoint(box.left + box.width / 2, box.top + box.height / 2);
  return box.top >= 0 && box.bottom <= window.innerHeight && !!hit && (hit === target || target.contains(hit));
});

/** Both buttons lie wholly above the bar, without scrolling anything. */
async function expectButtonsClearOfBar(page: Page): Promise<void> {
  const frame = composeFrame(page);
  await expect.poll(async () => (await iframeBox(page, "compose")).bottom).toBeLessThanOrEqual(await barTop(page));
  for (const id of ["#compose-encrypt", "#compose-cancel"]) {
    // The panel lays out its content a moment after Gmail's page has resized it.
    await expect.poll(async () => {
      const button = (await frame.locator(id).boundingBox())!;
      return button.y + button.height;
    }).toBeLessThanOrEqual(await barTop(page));
    const box = (await frame.locator(id).boundingBox())!;
    expect(box.y).toBeGreaterThanOrEqual((await iframeBox(page, "compose")).bottom - (await iframeBox(page, "compose")).height);
  }
  expect(await page.locator(".compose").evaluate((compose) => compose.scrollTop)).toBe(0);
}

for (const when of ["before", "after"]) {
  test(`with CC and BCC opened ${when} the panel, its buttons stay above Gmail's pinned bar`, async ({ context, extensionId }) => {
    await createIdentity(context, extensionId, "Pavel Test", OWN);
    const mail = await openMail(context, OWN, [OWN]);
    await pinBottomBar(mail);
    if (when === "before") await openCopyRows(mail);
    await mail.getByRole("button", { name: "Encrypt with Gmail E2EE" }).click();
    await getRefused(mail);
    if (when === "after") {
      const roomy = (await iframeBox(mail, "compose")).height;
      await openCopyRows(mail);
      await expect.poll(async () => (await iframeBox(mail, "compose")).height).toBeLessThan(roomy);
    }
    await expectButtonsClearOfBar(mail);
    expect((await iframeBox(mail, "compose")).height).toBeGreaterThanOrEqual(140);
    // The reason for the refusal is there to read, not scrolled away behind the buttons.
    await expect.poll(() => isInView(composeFrame(mail).locator("#compose-problems li"))).toBe(true);
    await expect(composeFrame(mail).locator("#compose-text")).toHaveValue("kept after the refusal");
    // A real click, which fails if the bar is in the way: the first asks, the second discards.
    const cancel = (await composeFrame(mail).locator("#compose-cancel").boundingBox())!;
    for (let click = 0; click < 2; click++) await mail.mouse.click(cancel.x + cancel.width / 2, cancel.y + cancel.height - 3);
    await expect(mail.locator('[data-gmail-e2ee="compose"]')).toHaveCount(0);
  });
}

test("many refused recipients leave room for the message and the buttons", async ({ context, extensionId }) => {
  await createIdentity(context, extensionId, "Pavel Test", OWN);
  const mail = await openMail(context, OWN, [OWN]);
  await pinBottomBar(mail);
  await openCopyRows(mail);
  await mail.getByRole("button", { name: "Encrypt with Gmail E2EE" }).click();
  await getRefused(mail);
  const frame = composeFrame(mail);
  await frame.locator("#compose-recipients").fill(Array.from({ length: 12 }, (_, index) => `stranger${index}@example.test`).join(", "));
  await frame.locator("#compose-encrypt").click();
  const problems = frame.locator("#compose-problems li");
  await expect(problems).toHaveCount(12);
  await expectButtonsClearOfBar(mail);
  await expect.poll(() => isInView(problems.first())).toBe(true);
  // The rest are a scroll away, and the strip with the buttons leaves most of the panel free.
  await frame.locator("#compose-problems").evaluate((list) => { list.scrollTop = list.scrollHeight; });
  await expect.poll(() => isInView(problems.last())).toBe(true);
  const strip = await frame.locator(".compose-actions").evaluate((actions) => actions.getBoundingClientRect().height);
  expect(strip).toBeLessThan((await iframeBox(mail, "compose")).height * 0.6);
});

test("a pinned bar that covers nothing, or a menu on top for a moment, does not shrink the panel", async ({ context, extensionId }) => {
  await createIdentity(context, extensionId, "Pavel Test", OWN);
  const mail = await openMail(context, OWN, [OWN]);
  await pinBottomBar(mail);
  await mail.getByRole("button", { name: "Encrypt with Gmail E2EE" }).click();
  await expect(composeFrame(mail).locator("#compose-text")).toBeVisible();
  await expect.poll(async () => (await iframeBox(mail, "compose")).height).toBeGreaterThan(190);
  const full = (await iframeBox(mail, "compose")).height;
  // Gmail adds menus and dialogs to the end of the page, outside the compose window.
  await mail.evaluate(() => {
    const menu = document.createElement("div");
    menu.style.cssText = "position:fixed;top:200px;left:0;width:700px;height:400px;background:#fff;z-index:9;";
    document.body.append(menu);
    window.dispatchEvent(new Event("resize"));
  });
  await mail.waitForTimeout(500);
  expect((await iframeBox(mail, "compose")).height).toBe(full);
});

test("the reader panel keeps its height when its width changes, and scrolls instead", async ({ context, extensionId }) => {
  const me = "pavel@example.test";
  await createIdentity(context, extensionId, "Pavel Test", me);
  const mail = await openMail(context, me, [me]);
  // The same length, but words that wrap differently.
  const texts = ["mmmm iiii ".repeat(20).trim(), "i m ".repeat(50).slice(0, 199)];
  for (const [index, text] of texts.entries()) {
    await composeEncrypted(mail, text);
    await mail.locator("#send").click();
    await expect(viewerFrame(mail, index).locator("#viewer-text")).toHaveText(text);
  }
  const heights = await mail.evaluate(async () => {
    const seen = new Set<string>();
    for (const frame of document.querySelectorAll<HTMLIFrameElement>('[data-gmail-e2ee="viewer"] iframe')) {
      for (const width of [600, 320, 180, 90]) {
        frame.style.width = `${width}px`;
        await new Promise((done) => setTimeout(done, 150));
        seen.add(frame.style.height);
      }
    }
    return [...seen];
  });
  expect(heights).toHaveLength(1);
  const scrolls = await viewerFrame(mail).locator("html").evaluate((page) => page.scrollHeight > page.clientHeight);
  expect(scrolls).toBe(true);
});

// The panel's sizes in Gmail's normal compose window, measured on 27 December 2026 with two
// recipients: while Gmail's own To field is unfolded, and once it has folded to one line.
for (const { when, width, height, text } of [
  { when: "unfolded", width: 477, height: 175, text: 32 }, { when: "folded", width: 492, height: 233, text: 72 }
]) {
  test(`with Gmail's To field ${when}, the message box and the number of recipients are in view`, async ({ context, extensionId }) => {
    await createIdentity(context, extensionId, "Pavel Test", OWN);
    const mail = await openMail(context, OWN, [OWN, "grace.hopper@example.test"]);
    await mail.getByRole("button", { name: "Encrypt with Gmail E2EE" }).click();
    const frame = composeFrame(mail);
    await expect(frame.locator("#compose-recipient-count")).toHaveText("2 recipients");
    // The panel opens small and grows once the page hears its height. Measured before that, the
    // area below would be made far too large, and then shrink by only a few pixels at a time.
    await expect.poll(async () => (await iframeBox(mail, "compose")).height).toBeGreaterThan(200);
    await expect.poll(() => mail.evaluate(([width, height]) => {
      const area = document.querySelector<HTMLElement>(".message-area")!;
      const panel = area.querySelector('[data-gmail-e2ee="compose"] iframe')!.getBoundingClientRect();
      const size = area.getBoundingClientRect();
      area.style.width = `${size.width + width - panel.width}px`;
      area.style.height = `${size.height + height - panel.height}px`;
      window.dispatchEvent(new Event("resize"));
      return [Math.round(panel.width), Math.round(panel.height)];
    }, [width, height])).toEqual([width, height]);
    const seen = await frame.locator("body").evaluate(() => {
      const box = (id: string) => document.getElementById(id)!.getBoundingClientRect();
      const middle = ({ top, bottom }: DOMRect) => (top + bottom) / 2;
      const actions = document.querySelector(".compose-actions")!.getBoundingClientRect();
      return {
        countBesideButtons: Math.abs(middle(box("compose-recipient-count")) - middle(box("compose-encrypt"))) < 4,
        buttonsInOneRow: box("compose-encrypt").top === box("compose-cancel").top,
        textInView: Math.min(box("compose-text").bottom, actions.top) - box("compose-text").top
      };
    });
    expect(seen).toMatchObject({ countBesideButtons: true, buttonsInOneRow: true });
    // At least the first line can be seen, and all of the box where Gmail leaves the room.
    expect(seen.textInView).toBeGreaterThanOrEqual(text);
  });
}
