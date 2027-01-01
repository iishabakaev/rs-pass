import { useQueryClient } from "@tanstack/react-query";
import { useNavigate } from "@tanstack/react-router";
import { useEffect } from "react";
import { exchangeStatusKey, useCredentialExchangeStatus } from "@/features/transfer/api/exchange";
import { backend } from "@/lib/backend";
import { usePlatform } from "@/lib/platform";

export function CredentialExchangeEvents() {
  const ios = usePlatform() === "ios";
  const pending = useCredentialExchangeStatus().data === true;
  const client = useQueryClient();
  const navigate = useNavigate();

  useEffect(() => {
    if (pending) void navigate({ to: "/transfer" });
  }, [pending, navigate]);

  useEffect(() => {
    if (!ios) return;
    const off = backend.onCredentialExchangeReceived(() => {
      void client.invalidateQueries({ queryKey: exchangeStatusKey });
      void navigate({ to: "/transfer" });
    });
    return () => {
      void off.then((unlisten) => unlisten());
    };
  }, [client, ios, navigate]);
  return null;
}
