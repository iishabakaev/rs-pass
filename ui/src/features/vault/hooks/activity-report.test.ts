import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { createActivityReport } from "./activity-report";

describe("createActivityReport", () => {
  beforeEach(() => vi.useFakeTimers());
  afterEach(() => vi.useRealTimers());

  it("reports the first input at once and a burst once more at the interval's end", () => {
    const report = vi.fn();
    const activity = createActivityReport(1000, report);
    activity.touch();
    expect(report).toHaveBeenCalledOnce();
    for (let i = 0; i < 9; i++) {
      vi.advanceTimersByTime(100);
      activity.touch();
    }
    expect(report).toHaveBeenCalledOnce();
    vi.advanceTimersByTime(100);
    expect(report).toHaveBeenCalledTimes(2);
    vi.advanceTimersByTime(5000);
    expect(report).toHaveBeenCalledTimes(2);
  });

  it("reports nothing without input", () => {
    const report = vi.fn();
    createActivityReport(1000, report);
    vi.advanceTimersByTime(60_000);
    expect(report).not.toHaveBeenCalled();
  });

  it("drops a pending report on stop", () => {
    const report = vi.fn();
    const activity = createActivityReport(1000, report);
    activity.touch();
    activity.touch();
    activity.stop();
    vi.advanceTimersByTime(5000);
    expect(report).toHaveBeenCalledOnce();
  });
});
