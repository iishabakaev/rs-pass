import { Trans } from "@lingui/react/macro";
import { ErrorText } from "@/components/ErrorText";
import { BackendError, type RejoinResult } from "@/lib/backend";

/** What did not simply join again: shared vaults to join later, rescued local vaults. */
export function RejoinSummary({ result }: { result: RejoinResult }) {
  return (
    <div role="status" className="flex flex-col gap-3 text-sm">
      <p>
        <Trans>This device uses the new Secret Key now.</Trans>
      </p>
      {result.rescued.length > 0 && (
        <p>
          <Trans>Local vaults copied with their history</Trans> {result.rescued.join(", ")}
        </p>
      )}
      {result.waiting.length > 0 && (
        <div className="flex flex-col gap-1">
          <p>
            <Trans>
              These shared vaults open again once their owner's device has synced. Then use “Join a
              vault shared with you” in Settings → Vaults with:
            </Trans>
          </p>
          <ul className="list-disc pl-5">
            {result.waiting.map((w) => (
              <li key={w.vault_id}>
                {w.name}: <span className="font-mono text-xs break-all">{w.location}</span>,{" "}
                <span className="font-mono text-xs break-all">{w.vault_id}</span>
                <ErrorText error={new BackendError(w.error.code, w.error.diagnostic)} />
              </li>
            ))}
          </ul>
        </div>
      )}
      {result.failed.length > 0 && (
        <div className="flex flex-col gap-1">
          <p>
            <Trans>These vaults need attention. Keep their old files and Emergency Kit.</Trans>
          </p>
          <ul className="list-disc pl-5">
            {result.failed.map((v) => (
              <li key={v.vault_id}>
                {v.name || v.vault_id}
                <ErrorText
                  error={new BackendError(v.error.code, v.error.diagnostic)}
                  message={
                    v.error.code === "not_synced" ? (
                      <Trans>Direct-only vault kept in place. Pair it separately.</Trans>
                    ) : undefined
                  }
                />
              </li>
            ))}
          </ul>
        </div>
      )}
    </div>
  );
}
