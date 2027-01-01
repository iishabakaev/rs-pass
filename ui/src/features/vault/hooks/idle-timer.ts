interface IdleTimer {
  touch(): void;
  stop(): void;
}

/** Only input before the deadline can extend it, even when the webview pauses timers. */
export function createIdleTimer(
  timeoutMs: number,
  onIdle: () => void,
  onActivity?: () => void,
): IdleTimer {
  let last = Date.now();
  let stopped = false;
  const stop = () => {
    stopped = true;
    clearTimeout(handle);
  };
  const expired = (now: number) => {
    if (stopped) return true;
    if (now - last < timeoutMs) return false;
    stop();
    onIdle();
    return true;
  };
  const check = () => {
    const now = Date.now();
    if (!expired(now)) handle = setTimeout(check, timeoutMs - (now - last));
  };
  let handle = setTimeout(check, timeoutMs);

  return {
    touch: () => {
      const now = Date.now();
      if (expired(now)) return;
      last = now;
      onActivity?.();
    },
    stop,
  };
}
