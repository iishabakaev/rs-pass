import type { InternalResponse } from "@/lib/bridge/internal";
import { identifyCaller, type SenderInfo } from "@/lib/bridge/sender-policy";
import type { DiagnosticBuffer, DiagnosticRelay, DiagnosticSnapshot } from "@/lib/diagnostics";

interface DiagnosticDeps {
  extensionId: string;
  origin: string;
  buffer: DiagnosticBuffer;
  relay: DiagnosticRelay;
}

/** Page/content callers cannot read, clear or supply diagnostic text. */
export function handleDiagnosticMessage(
  msg: unknown,
  sender: SenderInfo,
  deps: DiagnosticDeps,
): InternalResponse<DiagnosticSnapshot> | undefined {
  if (typeof msg !== "object" || msg === null || !("type" in msg) || msg.type !== "diagnostics")
    return undefined;
  if (identifyCaller(sender, deps.extensionId, deps.origin)?.kind !== "popup") {
    return { ok: false, error: "forbidden" };
  }
  if (!("action" in msg) || (msg.action !== "read" && msg.action !== "clear")) {
    return { ok: false, error: "invalid_request" };
  }
  if (msg.action === "clear") {
    deps.buffer.clear();
    void deps.relay.flush();
  }
  return { ok: true, result: deps.buffer.snapshot() };
}
