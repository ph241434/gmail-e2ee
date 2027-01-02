import { AUTO_LOCK_ALARM, AUTO_LOCK_MINUTES, LOCK_GUARD_DONE, LOCK_GUARD_PORT, LOCK_MARK_KEY, SESSION_KEY } from "./constants";

// The background worker never handles keys or plaintext. It keeps session storage closed
// to content scripts, locks the identity after a fixed time, and finishes a lock for a page
// that was closed in the middle of one.

// This is Chrome's default, stated explicitly so a future change cannot expose the
// unlocked key to scripts running in the Gmail page.
void chrome.storage.session.setAccessLevel({ accessLevel: "TRUSTED_CONTEXTS" });

chrome.runtime.onInstalled.addListener(({ reason }) => {
  if (reason === "install") void chrome.runtime.openOptionsPage();
});

chrome.storage.onChanged.addListener((changes, areaName) => {
  if (areaName !== "session" || !(SESSION_KEY in changes)) return;
  if (changes[SESSION_KEY].newValue === undefined) void chrome.alarms.clear(AUTO_LOCK_ALARM);
  else void chrome.alarms.create(AUTO_LOCK_ALARM, { delayInMinutes: AUTO_LOCK_MINUTES });
});

chrome.alarms.onAlarm.addListener((alarm) => {
  if (alarm.name === AUTO_LOCK_ALARM) void chrome.storage.session.remove(SESSION_KEY);
});

// A page that changes the passphrase saves the vault and then locks. If it goes away between
// the two, the connection ends without a word, and the lock is done here. At worst that locks
// when nothing was saved, which costs the user one more unlock.
chrome.runtime.onConnect.addListener((port) => {
  if (port.name !== LOCK_GUARD_PORT) return;
  let done = false;
  port.onMessage.addListener((message) => { done ||= message === LOCK_GUARD_DONE; });
  port.onDisconnect.addListener(() => {
    if (done) return;
    void chrome.storage.session.set({ [LOCK_MARK_KEY]: crypto.randomUUID() });
    void chrome.storage.session.remove(SESSION_KEY);
  });
});
