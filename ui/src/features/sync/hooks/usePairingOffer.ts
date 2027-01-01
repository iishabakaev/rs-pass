import { useEffect, useRef, useState } from "react";
import { BackendError, backend, type P2pOffer, type P2pPairing } from "@/lib/backend";

type OfferStage =
  | { stage: "idle" }
  | { stage: "waiting"; offer: P2pOffer }
  | { stage: "code"; offerId: string; code: string }
  | { stage: "paired" }
  | { stage: "failed"; error: unknown };

/** One P2P offer on this device and its progress from `p2p://pairing` events. */
export type OfferIntent = "device" | "account" | "member";
const offerFor = (intent: OfferIntent, vault: string) => {
  if (intent === "account") return backend.p2pAccountOffer(vault);
  if (intent === "member") return backend.p2pMemberOffer(vault);
  return backend.p2pOffer(vault);
};

export function usePairingOffer(vault: string, intent: OfferIntent = "device") {
  const [state, setState] = useState<OfferStage>({ stage: "idle" });
  const request = useRef(0);
  useEffect(() => {
    let stop: (() => void) | undefined;
    let active = true;
    void backend
      .onP2pPairing((e: P2pPairing) =>
        setState((prev) => {
          if (prev.stage !== "waiting" && prev.stage !== "code") return prev;
          const offerId = prev.stage === "waiting" ? prev.offer.offer_id : prev.offerId;
          if (offerId !== e.offer_id) return prev;
          if (e.state === "paired") return { stage: "paired" };
          if (e.state === "failed")
            return { stage: "failed", error: new BackendError(e.error, e.diagnostic) };
          return { stage: "code", offerId, code: e.code };
        }),
      )
      .then((unlisten) => {
        if (active) stop = unlisten;
        else unlisten();
      });
    return () => {
      active = false;
      request.current += 1;
      stop?.();
    };
  }, []);
  return {
    state,
    async start() {
      const current = ++request.current;
      try {
        const offer = await offerFor(intent, vault);
        if (current === request.current) setState({ stage: "waiting", offer });
      } catch (error) {
        if (current === request.current) setState({ stage: "failed", error });
      }
    },
    reset: () => {
      request.current += 1;
      setState({ stage: "idle" });
    },
  };
}
