import { useNavigate } from "@tanstack/react-router";
import { useCallback, useEffect, useRef, useState } from "react";
import { backend, type TotpSetupLogin } from "@/lib/backend";
import { useCancelTotpSetup, useSetupDecision, useTotpSetup } from "../api/setup";

export function useTotpSetupDialog() {
  const navigate = useNavigate();
  const [query, setQuery] = useState("");
  const [event, setEvent] = useState(0);
  const latest = useRef(0);
  const [choice, setChoice] = useState<{ id: string; login: TotpSetupLogin } | null>(null);
  const setup = useTotpSetup(query, event);
  const apply = useSetupDecision();
  const cancel = useCancelTotpSetup();

  const refresh = useCallback(() => {
    latest.current += 1;
    setEvent(latest.current);
    setQuery("");
    setChoice(null);
  }, []);

  useEffect(() => {
    const off = backend.onTotpSetupReceived(refresh);
    return () => void off.then((f) => f());
  }, [refresh]);

  const link = setup.data;
  const requestId = link?.request_id;
  const deadline = link?.deadline;
  const replacing = choice?.id === requestId ? choice?.login : null;
  const setReplacing = (login: TotpSetupLogin | null) =>
    setChoice(login && requestId ? { id: requestId, login } : null);
  useEffect(() => {
    if (!requestId || deadline === undefined) return;
    const timer = setTimeout(
      () => {
        if (event === latest.current) refresh();
      },
      Math.max(0, deadline - Date.now()),
    );
    return () => clearTimeout(timer);
  }, [deadline, requestId, event, refresh]);

  const failed = () => {
    if (event !== latest.current) return;
    setChoice(null);
    void setup.refetch();
  };
  const finish = (login: TotpSetupLogin | null, replace: boolean) => {
    if (!requestId || latest.current !== event) return;
    apply.mutate(
      { requestId, target: login?.target ?? null, replace },
      {
        onError: failed,
        onSuccess: (id) => {
          if (event !== latest.current) return;
          refresh();
          void navigate({ to: "/items/$itemId", params: { itemId: id } });
        },
      },
    );
  };
  const applying = apply.variables?.requestId === requestId;
  const cancelling = cancel.variables === requestId;
  return {
    setup: link ?? null,
    query,
    setQuery,
    replacing,
    setReplacing,
    pending: (applying && apply.isPending) || (cancelling && cancel.isPending),
    error: (applying && apply.error) || (cancelling && cancel.error) || setup.error,
    pick: (login: TotpSetupLogin) => (login.has_code ? setReplacing(login) : finish(login, false)),
    replace: () => replacing && finish(replacing, true),
    saveNew: () => finish(null, false),
    dismiss: () => {
      if (!requestId || latest.current !== event) return;
      cancel.mutate(requestId, {
        onError: failed,
        onSuccess: () => {
          if (event === latest.current) refresh();
        },
      });
    },
  };
}
