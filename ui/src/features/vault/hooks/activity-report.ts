interface ActivityReport {
  touch(): void;
  stop(): void;
}

/**
 * Throttles `report`: the first `touch()` reports at once, later ones at most once per
 * `intervalMs`; a touch inside the interval is reported at its end, so the last input counts.
 */
export function createActivityReport(intervalMs: number, report: () => void): ActivityReport {
  let last = Number.NEGATIVE_INFINITY;
  let handle: ReturnType<typeof setTimeout> | undefined;

  const send = () => {
    handle = undefined;
    last = Date.now();
    report();
  };

  return {
    touch: () => {
      const since = Date.now() - last;
      if (since >= intervalMs) send();
      else handle ??= setTimeout(send, intervalMs - since);
    },
    stop: () => clearTimeout(handle),
  };
}
