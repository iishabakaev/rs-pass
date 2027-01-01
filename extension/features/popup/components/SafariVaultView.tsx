import { Trans } from "@lingui/react/macro";
import { useMutation, useQuery } from "@tanstack/react-query";
import { Button } from "@ui/components/ui/button";
import { callBridge } from "@/lib/bridge/call";
import { BridgeError } from "@/lib/bridge/native-client";
import type { ErrorCode } from "@/lib/bridge/protocol";
import { useFill } from "../api/bridge-queries";
import { errorCode, errorText } from "../error-text";

async function suggestions(authenticate = false) {
  const reply = await callBridge("suggest", authenticate ? { authenticate: true } : undefined);
  if (!reply.ok) throw new BridgeError(reply.error);
  return reply.result.items;
}

function SafariError({
  code,
  method = "suggest",
}: {
  code: ErrorCode;
  method?: "suggest" | "fill";
}) {
  if (code === "locked") return null;
  if (code === "no_tab")
    return (
      <p role="alert">
        <Trans>Open a web page and allow rs-pass to access it in Safari.</Trans>
      </p>
    );
  if (code === "reauth_required" || (method === "suggest" && code === "not_found"))
    return (
      <p role="alert">
        <Trans>Open rs-pass to enable biometric unlock or copy the login from your vault.</Trans>
      </p>
    );
  return <p role="alert">{errorText(code, method)}</p>;
}

export function SafariVaultView() {
  const local = useQuery({
    queryKey: ["safari-suggestions"],
    queryFn: () => suggestions(),
    retry: false,
  });
  const authenticated = useMutation({ mutationFn: () => suggestions(true) });
  const fill = useFill();
  const rows = authenticated.data ?? local.data ?? [];
  const localError = local.isError ? errorCode(local.error) : null;
  const authError = authenticated.isError ? errorCode(authenticated.error) : null;
  const fillError = fill.isError ? errorCode(fill.error) : null;
  const busy = authenticated.isPending || fill.isPending;
  return (
    <section className="flex flex-col gap-2">
      {local.isPending && (
        <p role="status">
          <Trans>Finding matching logins…</Trans>
        </p>
      )}
      {localError && <SafariError code={localError} />}
      {authError && <SafariError code={authError} />}
      {fillError && <SafariError code={fillError} method="fill" />}
      {rows.length > 0 && (
        <ul className="flex flex-col gap-1">
          {rows.map((row) => (
            <li key={row.id}>
              <Button
                className="min-h-11 w-full justify-start"
                variant="outline"
                disabled={busy}
                onClick={() =>
                  fill.mutate(
                    { row },
                    {
                      onSuccess: ({ filled }) => {
                        if (filled) window.close();
                      },
                    },
                  )
                }
              >
                <span className="truncate">{row.title}</span>
                {row.username && (
                  <span className="truncate text-muted-foreground">{row.username}</span>
                )}
              </Button>
            </li>
          ))}
        </ul>
      )}
      {authenticated.data?.length === 0 && (
        <p role="status">
          <Trans>No logins for this page.</Trans>
        </p>
      )}
      {fill.isSuccess && !fill.data.filled && (
        <p role="status">
          <Trans>Nothing to fill on this page.</Trans>
        </p>
      )}
      {!rows.length &&
        !authenticated.data &&
        !local.isPending &&
        (!localError || localError === "locked" || localError === "reauth_required") && (
          <Button className="min-h-11" disabled={busy} onClick={() => authenticated.mutate()}>
            <Trans>Unlock to see matching logins</Trans>
          </Button>
        )}
    </section>
  );
}
