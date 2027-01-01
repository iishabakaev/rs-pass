import { describe, expect, it } from "vitest";
import type { ErrorCode } from "@/lib/bridge/protocol";
import { type DiagnosticOperation, diagnosticCode } from "@/lib/diagnostic-code";
import { type DiagnosticEntry, diagnosticText } from "@/lib/diagnostics";
import cases from "../../../crates/bridge/src/diagnostics/codes.json";
import { errorCode, errorText } from "./error-text";

describe("extension failure codes across UI and diagnostic reports", () => {
  it.each(cases)("keeps $expected identical to the desktop contract", ({ entry, expected }) => {
    const event = entry as DiagnosticEntry;
    const method = event.method ?? "status";
    const text = errorText(event.code, method);
    const report = diagnosticText({ version: "1.2.3", entries: [event] });
    expect(diagnosticCode(event.method, event.code)).toBe(expected);
    if (expected) {
      expect(text).toContain(`[${expected}]`);
      expect(report).toContain(`[${expected}]`);
    } else {
      expect(text).not.toContain("EXT-");
      expect(report).not.toContain("EXT-");
    }
  });

  it("never derives a code from arbitrary error descriptions or tokens", () => {
    const privateText = "private-password https://private.test/path /private/path";
    const code = errorCode({ code: privateText, message: privateText });
    expect(code).toBe("internal");
    expect(errorText(code, "fill")).toContain("[EXT-FILL-APP]");
    expect(errorText(code, "fill")).not.toContain("private");
    expect(diagnosticCode(privateText as DiagnosticOperation, "internal")).toBeNull();
    expect(diagnosticCode("fill", privateText as ErrorCode)).toBeNull();
    expect(diagnosticCode("__proto__" as DiagnosticOperation, "internal")).toBeNull();
  });
});
