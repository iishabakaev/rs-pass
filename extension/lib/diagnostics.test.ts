import { describe, expect, it, vi } from "vitest";
import type { NativeClient } from "./bridge/native-client";
import {
  DiagnosticBuffer,
  type DiagnosticEvent,
  DiagnosticRelay,
  diagnosticText,
  MAX_DIAGNOSTIC_ENTRIES,
} from "./diagnostics";

const failure: DiagnosticEvent = {
  event: "request_failed",
  method: "login_save",
  code: "internal",
};

describe("extension diagnostic buffer", () => {
  it("bounds history and retains only fixed metadata, never supplied values", () => {
    let now = 1;
    const buffer = new DiagnosticBuffer("private-secret-version", () => now++);
    for (let i = 0; i < MAX_DIAGNOSTIC_ENTRIES + 2; i++) {
      buffer.record({
        ...failure,
        password: "secret-value",
        url: "https://private.test/path",
      } as DiagnosticEvent);
    }
    for (const event of [
      { ...failure, code: "private-secret-code" },
      { ...failure, method: "private-secret-method" },
      { ...failure, method: "diagnostics_push" },
      { ...failure, event: "private-secret-event" },
    ])
      buffer.record(event as DiagnosticEvent);
    const snapshot = buffer.snapshot();
    expect(snapshot.version).toBe("0");
    expect(snapshot.entries).toHaveLength(MAX_DIAGNOSTIC_ENTRIES);
    expect(snapshot.entries[0]).toEqual({ at: 3, ...failure });
    expect(snapshot.entries.at(-1)?.at).toBe(102);
    const text = diagnosticText(snapshot);
    expect(text).toContain("request_failed login_save internal");
    for (const secret of ["secret", "private.test", "password", "https://"]) {
      expect(text).not.toContain(secret);
    }
    snapshot.entries.splice(0);
    expect(buffer.snapshot().entries).toHaveLength(MAX_DIAGNOSTIC_ENTRIES);
    buffer.clear();
    expect(buffer.snapshot().entries).toEqual([]);
  });

  it("rejects invalid timestamps and disconnect payloads without retaining them", () => {
    const now = vi.fn(() => 1);
    const buffer = new DiagnosticBuffer("0.1.0", now);
    for (const timestamp of [0, -1, Number.NaN, 1.5, Number.MAX_SAFE_INTEGER + 1]) {
      now.mockReturnValue(timestamp);
      buffer.record(failure);
    }
    now.mockReturnValue(1);
    buffer.record({ event: "disconnected", method: "fill", code: "host_missing" });
    buffer.record({ event: "disconnected", method: null, code: "internal" });
    buffer.record({ event: "disconnected", method: null, code: "desktop_not_running" });
    expect(buffer.snapshot().entries).toEqual([
      { at: 1, event: "disconnected", method: null, code: "desktop_not_running" },
    ]);
  });

  it("keeps locked and unpaired session transitions out of failure history", () => {
    const buffer = new DiagnosticBuffer("1.2.3", () => 1);
    buffer.record({ ...failure, code: "locked" });
    buffer.record({ ...failure, code: "not_paired" });
    expect(buffer.snapshot().entries).toEqual([]);
    expect(buffer.revision).toBe(0);
  });
});

describe("diagnostic snapshot delivery", () => {
  it("keeps a successful reconnect trigger while an older push is still failing", async () => {
    const buffer = new DiagnosticBuffer("0.1.0", () => 1);
    let fail: (error: Error) => void = () => {};
    const request = vi
      .fn(async () => null)
      .mockImplementationOnce(
        () =>
          new Promise<null>((_, reject) => {
            fail = reject;
          }),
      );
    const relay = new DiagnosticRelay(buffer, { request: request as NativeClient["request"] });
    relay.setAvailable(true);
    const first = relay.flush();
    void relay.flush(true);
    fail(new Error("old push failed"));
    await first;
    expect(request).toHaveBeenCalledTimes(2);
    await relay.flush();
  });

  it("waits for an authenticated connection and retries a failed push only when asked", async () => {
    const buffer = new DiagnosticBuffer("0.1.0", () => 1);
    buffer.record(failure);
    const request = vi.fn(async () => null).mockRejectedValueOnce(new Error("offline"));
    const relay = new DiagnosticRelay(buffer, { request: request as NativeClient["request"] });
    await relay.flush();
    expect(request).not.toHaveBeenCalled();
    relay.setAvailable(true);
    await relay.flush();
    expect(request).toHaveBeenCalledTimes(1);
    await Promise.resolve();
    expect(request).toHaveBeenCalledTimes(1);
    await relay.flush();
    expect(request).toHaveBeenLastCalledWith("diagnostics_push", buffer.snapshot());
    await relay.flush();
    expect(request).toHaveBeenCalledTimes(2);
    // A restarted desktop needs the same snapshot again after its status reply.
    await relay.flush(true);
    expect(request).toHaveBeenCalledTimes(3);
  });

  it("coalesces pushes and sends Clear received during an in-flight push", async () => {
    const buffer = new DiagnosticBuffer("0.1.0", () => 1);
    buffer.record(failure);
    let finish: (value: null) => void = () => {};
    const request = vi.fn(
      () =>
        new Promise<null>((resolve) => {
          finish = resolve;
        }),
    );
    const relay = new DiagnosticRelay(buffer, { request: request as NativeClient["request"] });
    relay.setAvailable(true);
    const first = relay.flush();
    expect(relay.flush()).toBe(first);
    buffer.clear();
    void relay.flush();
    finish(null);
    await first;
    expect(request).toHaveBeenCalledTimes(2);
    expect(request).toHaveBeenLastCalledWith("diagnostics_push", { version: "0.1.0", entries: [] });
    finish(null);
    await relay.flush();
  });
});
