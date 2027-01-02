// Shared plumbing for the reader and compose frames, which run on the extension's origin
// but are shown inside the Gmail page.

import { PAGE_ORIGINS } from "./constants";
import { parsePageMessage, type FrameToPageMessage, type PageToFrameMessage } from "./protocol";

/** The content script puts the frame's id in the URL fragment when it creates the frame. */
export const frameId = location.hash.slice(1);

/**
 * Sends a message to the page that embeds this frame. The target origin is always
 * explicit, so nothing is delivered if some other site managed to frame this page.
 */
export function postToPage(message: FrameToPageMessage): void {
  for (const origin of PAGE_ORIGINS) window.parent.postMessage(message, origin);
}

// The page can send this frame elsewhere without touching its `src`, and then show an imitation in
// its place. The frame's last act is to say so. A tab that is only set aside keeps its frames.
window.addEventListener("pagehide", (event) => {
  if (!event.persisted) postToPage({ type: "gmail-e2ee:leaving", frameId });
});

/** Listens for input from the embedding page, ignoring every other sender. */
export function onPageMessage(handler: (message: PageToFrameMessage) => void): void {
  window.addEventListener("message", (event) => {
    if (event.source !== window.parent || !PAGE_ORIGINS.includes(event.origin)) return;
    const message = parsePageMessage(event.data, frameId);
    if (message) handler(message);
  });
}

/**
 * Keeps the page informed of the height this frame wants. `chosen` can set that height itself;
 * while it returns nothing, the content's own height is reported. Returns a function that
 * reports again after `chosen` has a new answer. The page hears only of a height that is new:
 * a message without one would still show that something in the frame has changed.
 */
export function reportHeight(chosen: () => number | undefined = () => undefined): () => void {
  // The body's own height, not the document's scroll height: the latter never drops below
  // the frame's current height, so the frame could grow but never shrink.
  let reported: number | undefined;
  const report = () => {
    const height = chosen() ?? Math.ceil(document.body.getBoundingClientRect().height);
    if (height === reported) return;
    reported = height;
    postToPage({ type: "gmail-e2ee:resize", frameId, height });
  };
  new ResizeObserver(report).observe(document.body);
  report();
  return report;
}

/**
 * Opens the extension's own unlock window, or brings forward the one that is open. The
 * passphrase is never typed inside the Gmail page. Chrome opens the window, not this frame:
 * the page can find a window opened from a frame, and send it to another address.
 */
export async function openUnlockWindow(): Promise<void> {
  const url = chrome.runtime.getURL("popup.html");
  const [open] = await chrome.runtime.getContexts({ contextTypes: [chrome.runtime.ContextType.TAB], documentUrls: [url] });
  if (open) {
    await chrome.tabs.update(open.tabId, { active: true });
    await chrome.windows.update(open.windowId, { focused: true });
    return;
  }
  await chrome.windows.create({ url, type: "popup", width: 420, height: 500 });
}

export function element<T extends HTMLElement>(id: string): T {
  const found = document.getElementById(id);
  if (!found) throw new Error(`Element "${id}" was not found.`);
  return found as T;
}
