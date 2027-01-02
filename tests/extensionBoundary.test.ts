// The rules that keep Gmail away from the key manager and the unlocked key. Each of these could
// once be removed without any test noticing.
import { afterEach, beforeEach, describe, expect, test, vi } from "vitest";
import { GMAIL_ORIGIN, LOCK_GUARD_DONE, LOCK_GUARD_PORT, LOCK_MARK_KEY, SESSION_KEY } from "../extension/constants";
import manifest from "../extension/manifest.json";

afterEach(() => {
  vi.unstubAllGlobals();
  vi.resetModules();
});

describe("the manifest", () => {
  test("lets Gmail, and only Gmail, load the two panels and nothing else", () => {
    expect(manifest.web_accessible_resources).toEqual([
      { resources: ["viewer.html", "compose.html"], matches: [`${GMAIL_ORIGIN}/*`] }
    ]);
    expect(manifest.content_scripts.flatMap(({ matches }) => matches)).toEqual([`${GMAIL_ORIGIN}/*`]);
    expect(manifest).not.toHaveProperty("externally_connectable");
  });

  test("lets only Gmail frame the extension's pages, and runs no script from elsewhere", () => {
    const rules = manifest.content_security_policy.extension_pages.split(";").map((rule) => rule.trim());
    expect(rules).toContain(`frame-ancestors ${GMAIL_ORIGIN}`);
    expect(rules).toContain("script-src 'self'");
    expect(rules.filter((rule) => /^(?:frame-ancestors|script-src)/.test(rule))).toHaveLength(2);
  });
});

describe("the background worker", () => {
  type Listener = (...args: never[]) => void;
  const listeners: Record<string, Listener> = {};
  const session = { setAccessLevel: vi.fn(), set: vi.fn(), remove: vi.fn() };

  beforeEach(async () => {
    const on = (name: string) => ({ addListener: (listener: Listener) => { listeners[name] = listener; } });
    vi.clearAllMocks();
    vi.stubGlobal("chrome", {
      storage: { session, onChanged: on("changed") },
      runtime: { onInstalled: on("installed"), onConnect: on("connect"), openOptionsPage: vi.fn() },
      alarms: { onAlarm: on("alarm"), create: vi.fn(), clear: vi.fn() }
    });
    await import("../extension/background");
  });

  /** Opens a connection as a page would, and returns what the page can do with it. */
  function connect(name: string) {
    const port: Record<string, Listener> = {};
    const on = (event: string) => ({ addListener: (listener: Listener) => { port[event] = listener; } });
    listeners.connect({ name, onMessage: on("message"), onDisconnect: on("disconnect") } as never);
    return { say: (message: unknown) => port.message(message as never), goAway: () => port.disconnect?.() };
  }

  test("keeps scripts in the Gmail page away from the unlocked key", () => {
    expect(session.setAccessLevel.mock.calls).toEqual([[{ accessLevel: "TRUSTED_CONTEXTS" }]]);
  });

  test("locks for a page that went away before it had locked, and only then", () => {
    const finished = connect(LOCK_GUARD_PORT);
    finished.say(LOCK_GUARD_DONE);
    finished.goAway();
    connect("something else").goAway();
    expect(session.remove).not.toHaveBeenCalled();

    const interrupted = connect(LOCK_GUARD_PORT);
    interrupted.say("anything else");
    interrupted.goAway();
    expect(session.set.mock.calls).toEqual([[{ [LOCK_MARK_KEY]: expect.stringMatching(/^[0-9a-f-]{36}$/) }]]);
    expect(session.remove.mock.calls).toEqual([[SESSION_KEY]]);
  });
});

test("a panel listens only to the Gmail page around it", async () => {
  const parent = { postMessage: vi.fn() };
  let deliver: (event: object) => void = () => undefined;
  vi.stubGlobal("location", { hash: "#this-frame" });
  vi.stubGlobal("window", {
    parent, addEventListener: (type: string, listener: typeof deliver) => { if (type === "message") deliver = listener; }
  });
  const { onPageMessage } = await import("../extension/frame");
  const heard: unknown[] = [];
  onPageMessage((message) => heard.push(message));
  // All three know the frame's random ID, so only who sent it can make the difference.
  const data = { type: "gmail-e2ee:compose", frameId: "this-frame", recipients: ["bob@example.test"] };
  deliver({ source: {}, origin: GMAIL_ORIGIN, data });
  deliver({ source: parent, origin: "https://evil.example", data });
  expect(heard).toEqual([]);
  deliver({ source: parent, origin: GMAIL_ORIGIN, data });
  expect(heard).toEqual([data]);
});
