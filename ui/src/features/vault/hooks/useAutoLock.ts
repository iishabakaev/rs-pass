import { useEffect } from "react";
import { backend, IS_TAURI, type Platform } from "@/lib/backend";
import { isMobilePlatform } from "@/lib/platform";
import { createActivityReport } from "./activity-report";
import { createIdleTimer } from "./idle-timer";

const ACTIVITY = ["pointerdown", "pointermove", "keydown", "wheel", "touchstart"] as const;

/**
 * Minutes for the UI idle timer (touches, keys): the browser mock and phones. Desktop Tauri: 0,
 * Rust uses the OS idle time, else the input {@link useReportActivity} reports; phones have none.
 * `platform` unknown yet in Tauri: 0.
 */
export function uiIdleLockMinutes(
  tauri: boolean,
  platform: Platform | undefined,
  minutes: number,
): number {
  return !tauri || isMobilePlatform(platform) ? minutes : 0;
}

/** At most one report per this; auto-lock is 1 min at least. */
const REPORT_MS = 15_000;

/**
 * Desktop Tauri: reports user input to Rust (`vault_activity`), its idle measure where the OS
 * has no idle time. Only input counts: polling and refetch IPC calls never postpone the lock.
 */
export function useReportActivity(enabled: boolean): void {
  useEffect(() => {
    if (!enabled) return;
    const activity = createActivityReport(REPORT_MS, () => void backend.vaultActivity());
    for (const event of ACTIVITY) window.addEventListener(event, activity.touch, { passive: true });
    return () => {
      activity.stop();
      for (const event of ACTIVITY) window.removeEventListener(event, activity.touch);
    };
  }, [enabled]);
}

/** Runs `lock` after `minutes` of no user input; 0 disables. */
export function useAutoLock(minutes: number, lock: () => void): void {
  useEffect(() => {
    if (minutes <= 0) return;
    // A trailing desktop report could arrive after resume and reset mobile inactivity.
    const report = IS_TAURI ? () => void backend.vaultActivity() : undefined;
    const timer = createIdleTimer(minutes * 60_000, lock, report);
    for (const event of ACTIVITY) window.addEventListener(event, timer.touch, { passive: true });
    return () => {
      timer.stop();
      for (const event of ACTIVITY) window.removeEventListener(event, timer.touch);
    };
  }, [minutes, lock]);
}
