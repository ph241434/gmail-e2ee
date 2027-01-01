// The line on the key manager's first view that says what to do next. It only describes what is
// already saved: nothing here decides what may be encrypted, trusted or unlocked.

export type GuideStep = "recovery" | "backup" | "contact" | "verify";

export interface GuideState {
  /** A recovery code was set up, but would bring back other keys than the present ones. */
  recoveryOutdated: boolean;
  hasBackup: boolean;
  contacts: number;
  verifiedContacts: number;
}

const STORAGE_KEY = "gmail-e2ee-guide";

/** What the guide remembers in this browser: whether its last hint was hidden, and which identity was backed up. */
interface GuideMemory {
  hidden?: boolean;
  backedUp?: string;
}

/** What someone with an identity should do next, or undefined once everything is set up. */
export function getNextStep(state: GuideState): GuideStep | undefined {
  if (state.recoveryOutdated) return "recovery";
  if (!state.hasBackup) return "backup";
  if (!state.contacts) return "contact";
  return state.verifiedContacts ? undefined : "verify";
}

function read(): GuideMemory {
  try {
    const saved: unknown = JSON.parse(localStorage.getItem(STORAGE_KEY) ?? "{}");
    return typeof saved === "object" && saved !== null ? saved as GuideMemory : {};
  } catch {
    return {};
  }
}

/** The guide is a convenience, so a browser that refuses to remember it is not an error. */
function remember(change: GuideMemory): void {
  try {
    localStorage.setItem(STORAGE_KEY, JSON.stringify({ ...read(), ...change }));
  } catch {
    // Shown again next time.
  }
}

export const guideMemory = {
  get hidden(): boolean {
    return read().hidden === true;
  },
  set hidden(hidden: boolean) {
    remember({ hidden });
  },
  /** Tied to the key, so that a new or rotated key asks for a new backup. */
  isBackedUp(fingerprint: string | undefined): boolean {
    return fingerprint !== undefined && read().backedUp === fingerprint;
  },
  setBackedUp(fingerprint: string | undefined): void {
    remember({ backedUp: fingerprint });
  }
};
