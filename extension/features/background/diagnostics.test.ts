import { expect, it, vi } from "vitest";
import { authorize } from "@/lib/bridge/sender-policy";
import { DiagnosticBuffer, DiagnosticRelay } from "@/lib/diagnostics";
import { handleDiagnosticMessage } from "./diagnostics";

it("allows only its own popup to read or clear diagnostics and never accepts caller text", () => {
  const origin = "chrome-extension://ext/";
  const popup = { id: "ext", url: `${origin}popup.html` };
  const content = { id: "ext", url: "https://private.test/", frameId: 0, tab: { id: 1 } };
  const buffer = new DiagnosticBuffer("0.1.0", () => 1);
  buffer.record({ event: "request_failed", method: "passkey_create", code: "internal" });
  const request = vi.fn();
  const deps = {
    extensionId: "ext",
    origin,
    buffer,
    relay: new DiagnosticRelay(buffer, { request }),
  };
  for (const sender of [content, { ...popup, id: "other" }]) {
    for (const action of ["read", "clear"]) {
      expect(handleDiagnosticMessage({ type: "diagnostics", action }, sender, deps)).toEqual({
        ok: false,
        error: "forbidden",
      });
    }
  }
  const message = { type: "diagnostics", action: "read", text: "private-value" };
  const read = handleDiagnosticMessage(message, popup, deps);
  expect(read).toEqual({ ok: true, result: buffer.snapshot() });
  expect(JSON.stringify(read)).not.toContain("private-value");
  expect(
    authorize(
      { type: "bridge", method: "diagnostics_push", params: { text: "private-value" } },
      { kind: "popup" },
    ).ok,
  ).toBe(false);
  expect(handleDiagnosticMessage({ type: "diagnostics", action: "clear" }, popup, deps)).toEqual({
    ok: true,
    result: { version: "0.1.0", entries: [] },
  });
  // An offline clear never starts a host just to deliver diagnostics.
  expect(request).not.toHaveBeenCalled();
});
