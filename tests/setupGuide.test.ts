import { expect, test } from "vitest";
import { getNextStep } from "../src/ui/setupGuide";

const start = { recoveryOutdated: false, hasBackup: false, contacts: 0, verifiedContacts: 0 };

test("the next step goes from a backup to the first verified contact", () => {
  expect(getNextStep(start)).toBe("backup");
  expect(getNextStep({ ...start, hasBackup: true })).toBe("contact");
  expect(getNextStep({ ...start, hasBackup: true, contacts: 2 })).toBe("verify");
  expect(getNextStep({ ...start, hasBackup: true, contacts: 2, verifiedContacts: 1 })).toBeUndefined();
});

test("a missing backup is asked for even when contacts were added first", () => {
  expect(getNextStep({ ...start, contacts: 1, verifiedContacts: 1 })).toBe("backup");
});

test("a recovery code that would bring back old keys comes before everything else", () => {
  expect(getNextStep({ ...start, recoveryOutdated: true })).toBe("recovery");
});
