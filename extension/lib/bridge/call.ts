import { browser } from "wxt/browser";
import type { DiagnosticSnapshot } from "../diagnostics";
import type { BridgeCall, DiagnosticMessage, FillField, InternalResponse } from "./internal";
import type { Method, Params, Result } from "./protocol";

/** popup/content → background. `url` is never sent: the background takes it from the tab. */
export async function callBridge<M extends Method, R = Result<M>>(
  method: M,
  params?: Omit<Params<M>, "url"> &
    (M extends "fill" ? { page?: string; ticket?: string; role?: FillField } : unknown),
): Promise<InternalResponse<R>> {
  const msg: BridgeCall = { type: "bridge", method, params: params as Record<string, unknown> };
  return send<R>(msg);
}

export const callDiagnostics = (action: DiagnosticMessage["action"]) =>
  send<DiagnosticSnapshot>({ type: "diagnostics", action } satisfies DiagnosticMessage);

async function send<R>(msg: BridgeCall | DiagnosticMessage): Promise<InternalResponse<R>> {
  try {
    const res = (await browser.runtime.sendMessage(msg)) as InternalResponse<R> | undefined;
    return res ?? { ok: false, error: "internal" };
  } catch {
    return { ok: false, error: "internal" };
  }
}
