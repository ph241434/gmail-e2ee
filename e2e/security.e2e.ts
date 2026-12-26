// Browser regressions from the December 2026 security review.
import { composeEncrypted, composeFrame, createIdentity, everythingThePageSaw, expect, openMail, PASSPHRASE, test, writeMessage } from "./fixtures";

const ME = "pavel@example.test";

test("a key manager tab left open cannot overwrite an identity saved in another tab", async ({ context, extensionId }) => {
  const first = await createIdentity(context, extensionId, "First", ME);
  const fingerprint = await first.locator("#identity-fingerprint").textContent();
  const stale = await context.newPage();
  await stale.goto(`chrome-extension://${extensionId}/options.html`);
  await expect(stale.locator("#vault-status")).toHaveText("Vault unlocked");

  // Rotate in the first tab while the second has already asked for confirmation.
  await stale.locator("#advanced-key-options > summary").click();
  await stale.locator("#replace-name").fill("Second");
  await stale.locator("#replace-email").fill(ME);
  await stale.locator("#new-vault-passphrase").fill(PASSPHRASE);
  await stale.locator("#replace-vault").click();
  await expect(stale.locator("#vault-confirmation")).toBeVisible();
  await first.locator("#advanced-key-options > summary").click();
  await first.locator("#rotate-passphrase").fill(PASSPHRASE);
  await first.locator("#rotate-key").click();
  await first.locator("#confirm-vault-action").click();
  await expect(first.locator("#operation-status")).toContainText("Key rotated");
  const rotated = await first.locator("#identity-fingerprint").textContent();
  expect(rotated).not.toBe(fingerprint);

  // The dialog may already have been answered for: what matters is that nothing is replaced.
  await stale.locator("#new-vault-passphrase").evaluate((input: HTMLInputElement, value) => { input.value = value; }, PASSPHRASE);
  await stale.locator("#confirm-vault-action").click();
  await expect(stale.locator("#operation-status")).toContainText("changed in another window");
  await first.reload();
  await expect(first.locator("#identity-fingerprint")).toHaveText(rotated!);
});

test("a draft is kept across a lock and a rotation, and cleared for a different identity", async ({ context, extensionId }) => {
  const manager = await createIdentity(context, extensionId, "First", ME);
  const mail = await openMail(context, ME, [ME]);
  await mail.getByRole("button", { name: "Encrypt with Gmail E2EE" }).click();
  const frame = composeFrame(mail);
  await writeMessage(frame, "written by First");

  await manager.locator("#advanced-key-options > summary").click();
  await manager.locator("#rotate-passphrase").fill(PASSPHRASE);
  await manager.locator("#rotate-key").click();
  await manager.locator("#confirm-vault-action").click();
  await expect(manager.locator("#operation-status")).toContainText("Key rotated");
  await expect(frame.locator("#compose-text")).toHaveValue("written by First");
  await manager.locator("#vault-action").click();
  await expect(frame.locator("#compose-unlock")).toBeVisible();
  await expect(frame.locator("#compose-text")).toBeHidden();
  await manager.locator("#vault-passphrase").fill(PASSPHRASE);
  await manager.locator("#vault-action").click();
  await expect(frame.locator("#compose-text")).toBeVisible();
  await expect(frame.locator("#compose-text")).toHaveValue("written by First");
  await expect(frame.locator("#compose-recipients")).toHaveValue(ME);

  if (!await manager.locator("#replace-name").isVisible()) await manager.locator("#advanced-key-options > summary").click();
  await manager.locator("#replace-name").fill("Second");
  await manager.locator("#replace-email").fill("second@example.test");
  await manager.locator("#new-vault-passphrase").fill(PASSPHRASE);
  await manager.locator("#replace-vault").click();
  await manager.locator("#confirm-vault-action").click();
  await expect(frame.locator("#compose-status")).toHaveText("Signing as second@example.test.");
  await expect(frame.locator("#compose-text")).toHaveValue("");
  await expect(frame.locator("#compose-recipients")).toHaveValue("");
  await expect(frame.locator("#compose-problems")).toContainText("a different identity was unlocked");
});

test("locking while a message is being encrypted keeps it out of the email", async ({ context, extensionId }) => {
  await createIdentity(context, extensionId, "First", ME);
  const mail = await openMail(context, ME, [ME]);
  await mail.getByRole("button", { name: "Encrypt with Gmail E2EE" }).click();
  const frame = composeFrame(mail);
  await writeMessage(frame, "locked just in time");
  // Lock at the exact moment encryption has finished: the frame reads the session once
  // before encrypting and once more before it releases the result.
  await frame.locator("body").evaluate(() => {
    const area = chrome.storage.session as unknown as { get(key: string): Promise<unknown>; remove(key: string): Promise<void> };
    const get = area.get.bind(area);
    let reads = 0;
    area.get = async (key) => {
      reads += 1;
      if (reads === 2) await area.remove("unlockedIdentity");
      return get(key);
    };
  });
  await frame.locator("#compose-encrypt").click();
  await expect(frame.locator("#compose-unlock")).toBeVisible();
  await expect(frame.locator("#compose-problems")).toContainText("locked or changed identity while encrypting");
  expect(await everythingThePageSaw(mail)).not.toContain("BEGIN PGP MESSAGE");
  await expect(frame.locator("#compose-text")).toHaveValue("locked just in time");
});

test("if Gmail alters the encrypted text, the message is kept and offered for copying", async ({ context, extensionId }) => {
  await createIdentity(context, extensionId, "First", ME);
  const mail = await openMail(context, ME, [ME]);
  await mail.evaluate(() => {
    const body = document.querySelector("#body")!;
    body.addEventListener("input", () => { if (!body.textContent!.includes("LEFTOVER")) body.prepend("LEFTOVER plain text "); });
  });
  await mail.getByRole("button", { name: "Encrypt with Gmail E2EE" }).click();
  const frame = composeFrame(mail);
  await writeMessage(frame, "do not lose me");
  // Checked first, so a failure below can only mean the panel lost the text.
  await expect(frame.locator("#compose-text")).toHaveValue("do not lose me");
  await frame.locator("#compose-encrypt").click();
  await expect(frame.locator("#compose-problems")).toContainText("did not take the encrypted text");
  await expect(frame.locator("#compose-text")).toHaveValue("do not lose me");
  await expect(frame.locator("#compose-armored")).toHaveValue(/-----BEGIN PGP MESSAGE-----[\s\S]+-----END PGP MESSAGE-----/);
  await expect(mail.locator("#body")).toBeHidden();

  // Editing makes the finished text out of date, so it is withdrawn.
  await writeMessage(frame, "changed");
  await expect(frame.locator("#compose-fallback")).toBeHidden();
});

test("only To and CC addresses are picked up, never BCC or addresses elsewhere in the window", async ({ context, extensionId }) => {
  await createIdentity(context, extensionId, "First", ME);
  const mail = await openMail(context, ME, [ME], "carol@example.test");
  await mail.evaluate(() => {
    const stranger = document.createElement("span");
    stranger.setAttribute("email", "stranger@example.test");
    const bcc = document.createElement("div");
    bcc.setAttribute("name", "bcc");
    const hidden = document.createElement("div");
    hidden.setAttribute("role", "option");
    hidden.setAttribute("data-hovercard-id", "hidden@example.test");
    bcc.append(hidden);
    // Suggestions Gmail might show outside any field, one of them repeating the BCC address.
    const suggestion = hidden.cloneNode() as Element;
    document.querySelector("#compose-form")!.append(stranger, bcc, suggestion);
  });
  const open = () => mail.getByRole("button", { name: "Encrypt with Gmail E2EE" }).click();
  const recipients = composeFrame(mail).locator("#compose-recipients");
  await open();
  await expect(recipients).toHaveValue(`carol@example.test, ${ME}`);
  await composeFrame(mail).locator("#compose-cancel").click();

  // Without a To field, what is left is only the CC address: nothing is taken from elsewhere to fill the gap.
  await mail.evaluate(() => {
    document.querySelector("#to-chips")!.remove();
    const summary = document.createElement("span");
    summary.setAttribute("email", "hidden@example.test");
    document.querySelector("#compose-form")!.append(summary);
  });
  await open();
  await expect(recipients).toHaveValue("carol@example.test");
});

test("addresses still being typed in To or CC are picked up, and those in BCC are not", async ({ context, extensionId }) => {
  await createIdentity(context, extensionId, "First", ME);
  const mail = await openMail(context, ME);
  // The layout real Gmail used on 23 December 2026: each field is an element named to, cc
  // or bcc holding confirmed chips and an input, plus a summary line that repeats To and CC.
  await mail.evaluate(() => {
    const form = document.querySelector("#compose-form")!;
    const field = (name: string, chip: string, typed: string) => {
      const area = document.createElement("div");
      area.setAttribute("name", name);
      if (chip) {
        const option = document.createElement("div");
        option.setAttribute("role", "option");
        option.setAttribute("data-hovercard-id", chip);
        area.append(option);
      }
      const input = document.createElement("input");
      input.setAttribute("role", "combobox");
      input.value = typed;
      area.append(input);
      form.append(area);
    };
    field("to", "to@example.test", "");
    field("cc", "", "typed-cc@example.test,");
    field("bcc", "bcc@example.test", "typed-bcc@example.test,");
    const summary = document.createElement("div");
    summary.className = "aoD hl";
    for (const email of ["to@example.test", "typed-cc@example.test", "summary-cc@example.test", "typed-bcc@example.test"]) {
      const name = document.createElement("span");
      name.setAttribute("email", email);
      name.setAttribute("data-hovercard-id", email);
      summary.append(name);
    }
    form.append(summary);
  });
  await mail.getByRole("button", { name: "Encrypt with Gmail E2EE" }).click();
  const value = await composeFrame(mail).locator("#compose-recipients").evaluate(async (input: HTMLInputElement) => {
    for (let waited = 0; !input.value && waited < 5_000; waited += 50) await new Promise((done) => setTimeout(done, 50));
    return input.value;
  });
  expect(value.split(", ").sort()).toEqual(["summary-cc@example.test", "to@example.test", "typed-cc@example.test"]);
});

test("forged messages from the page or another frame are ignored", async ({ context, extensionId }) => {
  await createIdentity(context, extensionId, "First", ME);
  const mail = await openMail(context, ME);
  await mail.getByRole("button", { name: "Encrypt with Gmail E2EE" }).click();
  const frame = composeFrame(mail);
  await writeMessage(frame, "still here");
  await mail.evaluate(async () => {
    const compose = document.querySelector<HTMLIFrameElement>('[data-gmail-e2ee="compose"] iframe')!;
    const frameId = new URL(compose.src).hash.slice(1);
    // The page pretends to be the extension's frame.
    window.postMessage({ type: "gmail-e2ee:cancel", frameId }, "*");
    window.postMessage({ type: "gmail-e2ee:encrypted", frameId, armored: "FORGED" }, "*");
    // Another frame on the page pretends to be the page, and to be the extension's frame.
    const other = document.createElement("iframe");
    document.body.append(other);
    const index = [...document.querySelectorAll("iframe")].indexOf(compose);
    const script = other.contentDocument!.createElement("script");
    script.textContent = `
      parent.frames[${index}].postMessage({ type: "gmail-e2ee:compose", frameId: "${frameId}", recipients: ["forged@example.test"] }, "*");
      parent.postMessage({ type: "gmail-e2ee:encrypted", frameId: "${frameId}", armored: "FORGED" }, "*");`;
    other.contentDocument!.body.append(script);
    await new Promise((done) => setTimeout(done, 500));
  });
  await expect(frame.locator("#compose-text")).toHaveValue("still here");
  await expect(frame.locator("#compose-recipients")).toHaveValue("");
  await expect(mail.locator("#body")).not.toContainText("FORGED");
});

test("an email full of encrypted blocks opens a limited number of readers", async ({ context, extensionId }) => {
  await createIdentity(context, extensionId, "First", ME);
  const mail = await openMail(context, ME, [ME]);
  const armored = await composeEncrypted(mail, "x");
  await mail.evaluate((text) => {
    for (let count = 0; count < 120; count += 1) {
      const pre = document.createElement("pre");
      pre.textContent = text;
      document.querySelector("#thread")!.append(pre);
    }
  }, armored);
  const readers = mail.locator('[data-gmail-e2ee="viewer"]');
  await expect(readers).toHaveCount(50);
  await mail.waitForTimeout(1_000);
  await expect(readers).toHaveCount(50);
});

test("two messages in one block of text each get a reader, in order", async ({ context, extensionId }) => {
  await createIdentity(context, extensionId, "First", ME);
  const mail = await openMail(context, ME, [ME]);
  const texts = ["first message", "second message"];
  const armored: string[] = [];
  for (const text of texts) {
    armored.push(await composeEncrypted(mail, text));
    await mail.locator("#body").evaluate((body) => body.replaceChildren());
  }
  await mail.evaluate((text) => {
    const pre = document.createElement("pre");
    pre.textContent = text;
    document.querySelector("#thread")!.append(pre);
  }, armored.join("\n\n"));
  const readers = mail.locator('[data-gmail-e2ee="viewer"] iframe');
  await expect(readers).toHaveCount(2);
  for (const [index, text] of texts.entries()) {
    await expect(readers.nth(index).contentFrame().locator("#viewer-text")).toHaveText(text);
  }
});
