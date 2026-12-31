// The "Get started" steps at the top of the key manager. They only describe what is already
// saved: nothing here decides what may be encrypted, trusted or unlocked.

export type GuideStep = "identity" | "backup" | "contact" | "verify";

export interface GuideState {
  hasIdentity: boolean;
  hasBackup: boolean;
  contacts: number;
  verifiedContacts: number;
}

const STORAGE_KEY = "gmail-e2ee-guide";

/** What the guide remembers in this browser: whether it was hidden, and which identity was backed up. */
interface GuideMemory {
  hidden?: boolean;
  backedUp?: string;
}

/** The finished steps, and the first unfinished one, which is what the user should do next. */
export function getGuideProgress(state: GuideState): { done: Set<GuideStep>; next: GuideStep | undefined } {
  const finished: Record<GuideStep, boolean> = {
    identity: state.hasIdentity,
    backup: state.hasIdentity && state.hasBackup,
    contact: state.contacts > 0,
    verify: state.verifiedContacts > 0
  };
  const steps = Object.keys(finished) as GuideStep[];
  return { done: new Set(steps.filter((step) => finished[step])), next: steps.find((step) => !finished[step]) };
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
