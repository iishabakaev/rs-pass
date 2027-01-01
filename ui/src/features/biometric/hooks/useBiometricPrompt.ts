import { useEffect, useEffectEvent } from "react";
import { backend } from "@/lib/backend";
import { useSecretAction } from "@/lib/secret-action";
import { useRefreshBiometricStatus } from "../api/biometric";
import { autoPromptGate } from "./auto-prompt";

/** One biometric unlock attempt; a failure refreshes the status (too many failures, changed). */
export function useBiometricPrompt(onUnlocked: () => void) {
  const refresh = useRefreshBiometricStatus();
  const unlock = useSecretAction(async () => {
    autoPromptGate.begin();
    try {
      return await backend.biometricUnlock();
    } finally {
      autoPromptGate.end();
    }
  });
  const prompt = async () => {
    const result = await unlock.run();
    if (result.ok) onUnlocked();
    else void refresh();
  };
  return { prompt, pending: unlock.pending, error: unlock.error };
}

/**
 * Runs `prompt` as soon as this window is visible and focused (not behind other apps), at most
 * once per return to the app ({@link autoPromptGate}): a remounted unlock screen, or one shown
 * right after a prompt, does not ask again by itself.
 */
export function usePromptOnce(prompt: () => void) {
  const start = useEffectEvent(() => {
    if (document.visibilityState !== "visible" || !document.hasFocus()) return;
    if (autoPromptGate.claim()) prompt();
  });
  useEffect(() => {
    start();
    window.addEventListener("focus", start);
    document.addEventListener("visibilitychange", start);
    return () => {
      window.removeEventListener("focus", start);
      document.removeEventListener("visibilitychange", start);
    };
  }, []);
}
