import { useEffect, useEffectEvent, useState } from "react";
import { acceleratorFromKey, type KeyPlatform } from "@/lib/shortcuts";

interface RecorderState {
  recording: boolean;
  /** Combination held down so far. */
  pending: string | null;
  /** A key was pressed without a modifier. */
  needsModifier: boolean;
}

const IDLE: RecorderState = { recording: false, pending: null, needsModifier: false };

const anyModifier = (e: KeyboardEvent) => e.metaKey || e.ctrlKey || e.altKey || e.shiftKey;

/**
 * Key capture for a global shortcut. Listens on `window` in the capture phase so the app's own
 * shortcuts (Lock, copy) and browser ones (print) do not fire while recording. A combination is
 * recorded on the first key release after it: macOS sends no keyup for a key released while ⌘ is
 * held, so the release of a modifier counts too. Esc, Tab or leaving the window cancels.
 */
export function useShortcutRecorder(platform: KeyPlatform, onRecorded: (accel: string) => void) {
  const [state, setState] = useState(IDLE);
  const recorded = useEffectEvent(onRecorded);

  useEffect(() => {
    if (!state.recording) return;
    let candidate: string | null = null;
    const stop = () => setState(IDLE);
    const down = (e: KeyboardEvent) => {
      if ((e.key === "Escape" || e.key === "Tab") && !anyModifier(e)) {
        if (e.key === "Escape") e.preventDefault();
        return stop();
      }
      e.preventDefault();
      e.stopPropagation();
      candidate = acceleratorFromKey(e, platform);
      setState({ recording: true, pending: candidate, needsModifier: !anyModifier(e) });
    };
    const up = (e: KeyboardEvent) => {
      e.preventDefault();
      e.stopPropagation();
      if (!candidate) return;
      stop();
      recorded(candidate);
    };
    window.addEventListener("keydown", down, true);
    window.addEventListener("keyup", up, true);
    window.addEventListener("blur", stop);
    return () => {
      window.removeEventListener("keydown", down, true);
      window.removeEventListener("keyup", up, true);
      window.removeEventListener("blur", stop);
    };
  }, [state.recording, platform]);

  return {
    ...state,
    start: () => setState({ ...IDLE, recording: true }),
    cancel: () => setState(IDLE),
  };
}
