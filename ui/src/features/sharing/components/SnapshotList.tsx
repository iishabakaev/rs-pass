import { Trans } from "@lingui/react/macro";
import { useState } from "react";
import { ErrorText } from "@/components/ErrorText";
import { Button } from "@/components/ui/button";
import { useSnapshotActions, useSnapshotList } from "../api/snapshots";

export function SnapshotList({ vault }: { vault: string }) {
  const shares = useSnapshotList(vault);
  const actions = useSnapshotActions(vault);
  const [confirmation, setConfirmation] = useState<string>();
  const [pending, setPending] = useState(false);
  const [error, setError] = useState<unknown>();

  async function revoke(id: string) {
    if (pending) return;
    setError(undefined);
    setPending(true);
    try {
      await actions.revoke(id);
      setConfirmation(undefined);
    } catch (failure) {
      setError(failure);
    } finally {
      setPending(false);
    }
  }

  return (
    <section className="space-y-2 border-t pt-3">
      <h3 className="font-medium">
        <Trans>Unexpired shares</Trans>
      </h3>
      <ErrorText error={shares.error ?? error} />
      {shares.isPending && (
        <p>
          <Trans>Loading shares…</Trans>
        </p>
      )}
      {shares.data?.length === 0 && (
        <p>
          <Trans>No unexpired shares.</Trans>
        </p>
      )}
      <ul className="divide-y">
        {shares.data?.map((share) => {
          const expiry =
            share.expires_ms === null ? null : new Date(share.expires_ms).toLocaleString();
          const ready = share.ready_ms === null ? null : new Date(share.ready_ms).toLocaleString();
          return (
            <li key={share.id} className="space-y-1 py-2">
              <p>
                {share.escrow ? (
                  <Trans>Whole-vault emergency access</Trans>
                ) : share.delay_ms ? (
                  <Trans>Emergency access</Trans>
                ) : (
                  <Trans>Item link</Trans>
                )}
              </p>
              <p className="break-all text-xs text-muted-foreground">{share.id}</p>
              {expiry && (
                <p>
                  <Trans>Expires {expiry}</Trans>
                </p>
              )}
              {share.delay_ms ? (
                ready ? (
                  <p>
                    <Trans>Requested. Ready at {ready}.</Trans>
                  </p>
                ) : (
                  <p>
                    <Trans>Awaiting request</Trans>
                  </p>
                )
              ) : (
                <p>
                  <Trans>Openings left: {share.openings}</Trans>
                </p>
              )}
              {confirmation === share.id ? (
                <div className="space-x-2">
                  <Button
                    size="sm"
                    variant="destructive"
                    disabled={pending}
                    onClick={() => void revoke(share.id)}
                  >
                    <Trans>Confirm revocation</Trans>
                  </Button>
                  <Button
                    size="sm"
                    variant="ghost"
                    disabled={pending}
                    onClick={() => setConfirmation(undefined)}
                  >
                    <Trans>Cancel</Trans>
                  </Button>
                </div>
              ) : (
                <Button
                  size="sm"
                  variant="outline"
                  disabled={pending}
                  onClick={() => setConfirmation(share.id)}
                >
                  <Trans>Revoke</Trans>
                </Button>
              )}
            </li>
          );
        })}
      </ul>
    </section>
  );
}
