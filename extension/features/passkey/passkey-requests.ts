import { CANCEL } from "@/lib/prompt";
import { ConditionalPasskeys } from "./conditional";
import { type FlowDeps, runPasskeyRequest } from "./flow";
import { servePasskeyPage } from "./page-channel";

export class PasskeyRequests {
  readonly conditional: ConditionalPasskeys;

  constructor(win: Window, deps: FlowDeps) {
    this.conditional = new ConditionalPasskeys(deps.host, deps.call);
    servePasskeyPage(win, async (request, signal) => {
      const close = () => {
        this.conditional.cancel();
        deps.prompt.close();
      };
      signal.addEventListener("abort", close, { once: true });
      try {
        if (request.conditional) return await this.conditional.begin(request.options);
        const scoped = {
          ...deps,
          prompt: {
            ask: (view: Parameters<typeof deps.prompt.ask>[0]) =>
              signal.aborted ? Promise.resolve(CANCEL) : deps.prompt.ask(view),
            close,
          },
        };
        return await runPasskeyRequest(scoped, request.op, request.options);
      } finally {
        signal.removeEventListener("abort", close);
        if (!signal.aborted) close();
      }
    });
  }
}
