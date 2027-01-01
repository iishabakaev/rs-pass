import { Trans } from "@lingui/react/macro";
import { ErrorText } from "@/components/ErrorText";
import { BackendError } from "@/lib/backend";
import type { RekeyReport } from "../api/account";

type Failure = RekeyReport["not_rekeyed"][number]["error"];

function details(error: Failure) {
  return <ErrorText error={new BackendError(error.code, error.diagnostic)} />;
}

export function NotRekeyedList({ report }: { report: RekeyReport }) {
  const { switched, not_rekeyed: pending, reopen_error: reopen } = report;
  return (
    <div role="status" className="flex flex-col gap-3 text-sm">
      {pending.length > 0 && (
        <div role="alert" className="rounded-lg border border-destructive p-3">
          <p>
            <Trans>
              Keep both Emergency Kits. These files still use the old key. Fix the errors, then
              choose “Resume key change” with both kits on this device.
            </Trans>
          </p>
          <ul className="list-disc pl-5">
            {pending.map((v) => (
              <li key={v.vault_id}>
                <span className="font-medium">{v.name || v.vault_id}</span>{" "}
                {v.stage === "staged" && <Trans>Saved locally, key change pending</Trans>}
                {v.stage === "unconfirmed" && <Trans>Publication unconfirmed</Trans>}
                {v.stage === "announced" && <Trans>Published, local change pending</Trans>}
                {v.stage === "skipped" && <Trans>Skipped</Trans>}
                {details(v.error)}
              </li>
            ))}
          </ul>
        </div>
      )}
      {switched.length > 0 && (
        <>
          <p>
            <Trans>
              Use the new Emergency Kit for these files. Verify sync on each destination before
              rejoining other devices.
            </Trans>
          </p>
          <ul className="list-disc space-y-2 pl-5">
            {switched.map((v) => (
              <li key={v.vault_id}>
                <span className="font-medium">{v.name || v.vault_id}</span>
                {v.key_store_error && (
                  <>
                    <p>
                      <Trans>This device could not save the key. Use your new kit to unlock.</Trans>
                    </p>
                    {details(v.key_store_error)}
                  </>
                )}
                {v.rotation_error && (
                  <>
                    <p>
                      <Trans>Rotation incomplete. Keep both kits and resume the change.</Trans>
                    </p>
                    {details(v.rotation_error)}
                  </>
                )}
                {v.sync_errors.length > 0 && (
                  <>
                    <p>
                      <Trans>Sync again with the new key and check delivery.</Trans>
                    </p>
                    {Array.from(
                      new Map(
                        v.sync_errors.map(
                          (error) => [error.diagnostic ?? error.code, error] as const,
                        ),
                      ),
                      ([code, error]) => (
                        <div key={code}>{details(error)}</div>
                      ),
                    )}
                  </>
                )}
              </li>
            ))}
          </ul>
        </>
      )}
      {reopen && (
        <>
          <p>
            <Trans>Personal could not reopen. Unlock it with the key shown for that file.</Trans>
          </p>
          {details(reopen)}
        </>
      )}
    </div>
  );
}
