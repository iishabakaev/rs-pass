import { announceChannel } from "./channel-handshake";
import {
  extAck,
  extOutcome,
  type Outcome,
  type PageRequest,
  parsePageRequest,
} from "./page-messages";

type Request = Extract<PageRequest, { options: unknown }>;
type Handler = (request: Request, signal: AbortSignal) => Promise<Outcome>;

/** Requests from the page are untrusted. Abort or replacement invalidates the prior handler. */
export function servePasskeyPage(win: Window, handle: Handler): void {
  const channel = announceChannel(win.document);
  let current: { id: string; controller: AbortController } | null = null;
  const post = (message: unknown) => win.postMessage(message, win.location.origin);
  win.addEventListener("message", (event) => {
    if (event.source !== win) return;
    const request = parsePageRequest(event.data, channel);
    if (!request) return;
    if (request.op === "abort") {
      if (current?.id === request.id) current.controller.abort();
      return;
    }
    current?.controller.abort();
    const controller = new AbortController();
    current = { id: request.id, controller };
    post(extAck(channel, request.id));
    void handle(request, controller.signal)
      .catch((): Outcome => ({ kind: "fallback" }))
      .then((outcome) => {
        if (current?.controller === controller) current = null;
        post(
          extOutcome(
            channel,
            request.id,
            controller.signal.aborted ? { kind: "error", name: "NotAllowedError" } : outcome,
          ),
        );
      });
  });
  win.addEventListener("pagehide", () => current?.controller.abort());
}
