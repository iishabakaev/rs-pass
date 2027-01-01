import { useEffect } from "react";
import { useSettings } from "@/features/settings/api/settings";
import {
  uiIdleLockMinutes,
  useAutoLock,
  useReportActivity,
} from "@/features/vault/hooks/useAutoLock";
import { useLockVault } from "@/features/vault/hooks/useLockVault";
import { IS_TAURI } from "@/lib/backend";
import { isMobilePlatform, usePlatform } from "@/lib/platform";

/**
 * Ctrl/Cmd+Shift+L. Desktop Tauri: Rust runs the idle/sleep timer and this
 * window reports its input to it; phones and the browser mock use the UI idle timer on in-app
 * input ({@link uiIdleLockMinutes}).
 */
export function AutoLock() {
  const { data: settings } = useSettings();
  const platform = usePlatform();
  const lock = useLockVault();
  const minutes = settings?.auto_lock_minutes ?? 15;
  useAutoLock(uiIdleLockMinutes(IS_TAURI, platform, minutes), lock);
  useReportActivity(IS_TAURI && platform !== undefined && !isMobilePlatform(platform));

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.shiftKey && e.key.toLowerCase() === "l") {
        e.preventDefault();
        void lock();
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [lock]);

  return null;
}
