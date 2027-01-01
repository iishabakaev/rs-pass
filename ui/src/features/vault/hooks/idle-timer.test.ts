import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { createIdleTimer } from "./idle-timer";

describe("createIdleTimer", () => {
  beforeEach(() => vi.useFakeTimers());
  afterEach(() => vi.useRealTimers());

  it("fires after the timeout without activity", () => {
    const onIdle = vi.fn();
    createIdleTimer(1000, onIdle);
    vi.advanceTimersByTime(999);
    expect(onIdle).not.toHaveBeenCalled();
    vi.advanceTimersByTime(1);
    expect(onIdle).toHaveBeenCalledOnce();
  });

  it("restarts the countdown on activity", () => {
    const onIdle = vi.fn();
    const timer = createIdleTimer(1000, onIdle);
    vi.advanceTimersByTime(800);
    timer.touch();
    vi.advanceTimersByTime(800);
    expect(onIdle).not.toHaveBeenCalled();
    vi.advanceTimersByTime(200);
    expect(onIdle).toHaveBeenCalledOnce();
  });

  it("stops", () => {
    const onIdle = vi.fn();
    createIdleTimer(1000, onIdle).stop();
    vi.advanceTimersByTime(5000);
    expect(onIdle).not.toHaveBeenCalled();
  });

  it("reports live input but locks before accepting input after a suspended timeout", () => {
    const lock = vi.fn();
    const report = vi.fn();
    const timer = createIdleTimer(60_000, lock, report);
    timer.touch();
    vi.advanceTimersByTime(40_000);
    vi.setSystemTime(Date.now() + 25_000);
    timer.touch();
    expect(lock).toHaveBeenCalledOnce();
    expect(report).toHaveBeenCalledOnce();
    vi.advanceTimersByTime(60_000);
    expect(lock).toHaveBeenCalledOnce();
  });
});
