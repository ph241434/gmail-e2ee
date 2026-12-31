import { describe, expect, it } from "vitest";
import { getGuideProgress, type GuideState } from "../src/ui/setupGuide";

const progress = (state: Partial<GuideState>) => {
  const { done, next } = getGuideProgress({ hasIdentity: false, hasBackup: false, contacts: 0, verifiedContacts: 0, ...state });
  return { done: [...done], next };
};

describe("setup guide", () => {
  it("walks from the identity to the first verified contact", () => {
    expect(progress({})).toEqual({ done: [], next: "identity" });
    expect(progress({ hasIdentity: true })).toEqual({ done: ["identity"], next: "backup" });
    expect(progress({ hasIdentity: true, hasBackup: true })).toEqual({ done: ["identity", "backup"], next: "contact" });
    expect(progress({ hasIdentity: true, hasBackup: true, contacts: 1 })).toEqual({ done: ["identity", "backup", "contact"], next: "verify" });
    expect(progress({ hasIdentity: true, hasBackup: true, contacts: 1, verifiedContacts: 1 }).next).toBeUndefined();
  });

  it("asks for the backup even when contacts were added first", () => {
    expect(progress({ hasIdentity: true, contacts: 2, verifiedContacts: 1 })).toEqual({ done: ["identity", "contact", "verify"], next: "backup" });
  });

  it("does not count a backup once its identity is gone", () => {
    expect(progress({ hasBackup: true, contacts: 1 })).toEqual({ done: ["contact"], next: "identity" });
  });
});
