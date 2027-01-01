import { useEffect, useEffectEvent, useRef, useState } from "react";
import {
  BackendError,
  backend,
  type MemberRole,
  type P2pOffer,
  type P2pPairing,
} from "@/lib/backend";
import { useSecretAction } from "@/lib/secret-action";
import { useRefreshMembers } from "../api/sharing";

export function useDirectInvitation(vault: string) {
  const [role, setRole] = useState<MemberRole>("editor");
  const [offer, setOffer] = useState<P2pOffer | null>(null);
  const [event, setEvent] = useState<P2pPairing | null>(null);
  const offerId = useRef<string | null>(null);
  const refresh = useRefreshMembers(vault);
  const onEvent = useEffectEvent((next: P2pPairing) => {
    if (next.offer_id !== offerId.current) return;
    setOffer(null);
    setEvent(next);
    if (next.state !== "code") void refresh();
  });
  useEffect(() => {
    let active = true;
    const listener = backend.onP2pPairing((next) => {
      if (active) onEvent(next);
    });
    return () => {
      active = false;
      void listener.then((stop) => stop());
    };
  }, []);

  const action = useSecretAction((password: string) =>
    backend.p2pInvitationOffer(vault, role, password),
  );
  const start = async (password: string) => {
    const result = await action.run(password);
    if (result.ok) {
      offerId.current = result.value.offer_id;
      setOffer(result.value);
    }
  };

  return {
    role,
    setRole,
    offer,
    event,
    start,
    pending: action.pending,
    error:
      event?.state === "failed" ? new BackendError(event.error, event.diagnostic) : action.error,
  };
}
