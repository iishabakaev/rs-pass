/** No automatic prompt this soon after a prompt ended (a lock right after unlocking must not loop). */
export const AUTO_PROMPT_COOLDOWN_MS = 3_000;

/**
 * When the unlock screen may ask for biometrics by itself: once per return to the app (page
 * hidden → shown; the first launch counts as one), never while a prompt runs, never right after
 * one ended. The button always prompts.
 */
export function createAutoPromptGate(now: () => number = () => Date.now()) {
  let visit = 0;
  let promptedVisit = -1;
  let running = 0;
  let endedAt = Number.NEGATIVE_INFINITY;
  return {
    /** The page was hidden (app in the background): the next return may prompt again. */
    hidden() {
      visit += 1;
    },
    begin() {
      running += 1;
    },
    end() {
      running -= 1;
      endedAt = now();
    },
    /** Claims this visit's automatic prompt; false if not allowed now. */
    claim(): boolean {
      if (running > 0 || promptedVisit === visit) return false;
      if (now() - endedAt < AUTO_PROMPT_COOLDOWN_MS) return false;
      promptedVisit = visit;
      return true;
    },
  };
}

export const autoPromptGate = createAutoPromptGate();

if (typeof document !== "undefined") {
  document.addEventListener("visibilitychange", () => {
    if (document.visibilityState === "hidden") autoPromptGate.hidden();
  });
}
