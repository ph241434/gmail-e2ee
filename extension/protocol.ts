// Messages between the Gmail page (content script) and the extension's frames.
// Plaintext and keys never appear in any of them. Everything arriving from the page
// side is untrusted input; everything sent to the page is safe for the page to see.

export const MESSAGE_PREFIX = "gmail-e2ee:";

/** Upper bounds on what a frame accepts from the page. */
export const MAX_ARMORED_LENGTH = 5_000_000;
export const MAX_HINT_LENGTH = 320;
export const MAX_RECIPIENT_HINTS = 60;
const MAX_ADDRESS_LENGTH = 254;
/** One address and nothing else: no name, blank or separator that could hide a second one. */
const PLAIN_ADDRESS = /^[^\s@<>",;]+@[^\s@<>",;]+\.[^\s@<>",;]+$/;

/** Frame to page: the frame has loaded and wants its input. */
export interface ReadyMessage { type: "gmail-e2ee:ready"; frameId: string }
/** Page to reader frame: one armored message and the sender address the page displays. */
export interface ShowMessage { type: "gmail-e2ee:show"; frameId: string; armored: string; claimedSender?: string }
/** Page to compose frame: addresses found in the To and CC fields. */
export interface ComposeMessage { type: "gmail-e2ee:compose"; frameId: string; recipients: string[] }
/** Frame to page: the frame's content height in pixels. */
export interface ResizeMessage { type: "gmail-e2ee:resize"; frameId: string; height: number }
/** Compose frame to page: the finished armored message. `attempt` ties the page's answer to it. */
export interface EncryptedMessage { type: "gmail-e2ee:encrypted"; frameId: string; attempt: number; armored: string }
/** Compose frame to page: the user closed the editor without encrypting. */
export interface CancelMessage { type: "gmail-e2ee:cancel"; frameId: string }

/** Frame to page: this frame's page is going away, because something has sent the frame to another one. */
export interface LeavingMessage { type: "gmail-e2ee:leaving"; frameId: string }

/** Page to compose frame: Gmail's editor did not take the encrypted text, so nothing may be discarded. */
export interface InsertFailedMessage { type: "gmail-e2ee:insert-failed"; frameId: string; attempt: number }

export type FrameToPageMessage = ReadyMessage | ResizeMessage | EncryptedMessage | CancelMessage | LeavingMessage;
export type PageToFrameMessage = ShowMessage | ComposeMessage | InsertFailedMessage;

export function newFrameId(): string {
  return crypto.randomUUID();
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function isPlainAddress(value: unknown): value is string {
  return typeof value === "string" && value.length <= MAX_ADDRESS_LENGTH && PLAIN_ADDRESS.test(value);
}

/** Validates a message arriving in a frame from the page. Returns undefined for anything unexpected. */
export function parsePageMessage(data: unknown, frameId: string): PageToFrameMessage | undefined {
  if (!isRecord(data) || data.frameId !== frameId) return undefined;
  if (data.type === "gmail-e2ee:show") {
    if (typeof data.armored !== "string" || data.armored.length > MAX_ARMORED_LENGTH) return undefined;
    const claimedSender = typeof data.claimedSender === "string" && data.claimedSender.length <= MAX_HINT_LENGTH
      ? data.claimedSender : undefined;
    return { type: data.type, frameId, armored: data.armored, claimedSender };
  }
  if (data.type === "gmail-e2ee:compose") {
    // One bad entry spoils the list: dropping only that one would quietly leave someone out.
    // An empty list still counts as the page's one suggestion, so it cannot send another later.
    const recipients = Array.isArray(data.recipients) && data.recipients.every(isPlainAddress)
      ? data.recipients.slice(0, MAX_RECIPIENT_HINTS) : [];
    return { type: data.type, frameId, recipients };
  }
  if (data.type === "gmail-e2ee:insert-failed") {
    return typeof data.attempt === "number" ? { type: data.type, frameId, attempt: data.attempt } : undefined;
  }
  return undefined;
}

/** Validates a message arriving in the page from a frame. Returns undefined for anything unexpected. */
export function parseFrameMessage(data: unknown): FrameToPageMessage | undefined {
  if (!isRecord(data) || typeof data.frameId !== "string" || typeof data.type !== "string") return undefined;
  const { frameId } = data;
  switch (data.type) {
    case "gmail-e2ee:ready":
    case "gmail-e2ee:cancel":
    case "gmail-e2ee:leaving":
      return { type: data.type, frameId };
    case "gmail-e2ee:resize":
      return typeof data.height === "number" && Number.isFinite(data.height)
        ? { type: data.type, frameId, height: data.height } : undefined;
    case "gmail-e2ee:encrypted":
      return typeof data.armored === "string" && data.armored.length <= MAX_ARMORED_LENGTH && typeof data.attempt === "number"
        ? { type: data.type, frameId, attempt: data.attempt, armored: data.armored } : undefined;
    default:
      return undefined;
  }
}
