import { Trans } from "@lingui/react/macro";
import { Button } from "@ui/components/ui/button";
import { useState } from "react";
import { usePair } from "../api/bridge-queries";
import { errorCode, errorText } from "../error-text";
import { randomPairCode } from "../pair-code";

function focusPairingStatus(element: HTMLElement | null) {
  element?.focus();
}

export function PairView({ autoFocus }: { autoFocus: boolean }) {
  const pair = usePair();
  const [code, setCode] = useState<string | null>(null);
  const start = () => {
    const next = randomPairCode();
    setCode(next);
    pair.mutate(next);
  };

  if (pair.isPending && code) {
    return (
      <section
        className="flex flex-col items-center gap-2"
        aria-labelledby="pair-instructions pair-code"
        tabIndex={-1}
        ref={focusPairingStatus}
      >
        <p id="pair-instructions">
          <Trans>Check that rs-pass shows the same code, then approve:</Trans>
        </p>
        <p id="pair-code" className="font-mono text-3xl tracking-[0.3em]">
          <span aria-hidden>{code}</span>
          <span className="sr-only">{[...code].join(" ")}</span>
        </p>
        <p className="text-muted-foreground" role="status">
          <Trans>Waiting for approval…</Trans>
        </p>
      </section>
    );
  }
  return (
    <section className="flex flex-col gap-2">
      <p>
        <Trans>Connect this browser to the rs-pass desktop app.</Trans>
      </p>
      {pair.isError && (
        <p role="alert" className="text-destructive">
          {errorText(errorCode(pair.error), "pair")}
        </p>
      )}
      <Button onClick={start} autoFocus={autoFocus || pair.isError}>
        <Trans>Pair</Trans>
      </Button>
    </section>
  );
}
