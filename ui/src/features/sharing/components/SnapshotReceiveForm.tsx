import { Trans, useLingui } from "@lingui/react/macro";
import { type FormEvent, useId, useState } from "react";
import { ErrorText } from "@/components/ErrorText";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import type { SnapshotAction, SnapshotReceipt } from "@/lib/backend";
import { useSnapshotActions } from "../api/snapshots";

export function SnapshotReceiveForm({ vault }: { vault: string }) {
  const { t } = useLingui();
  const formId = useId();
  const [action, setAction] = useState<SnapshotAction>("open");
  const [pending, setPending] = useState(false);
  const [receipt, setReceipt] = useState<SnapshotReceipt>();
  const [error, setError] = useState<unknown>();
  const actions = useSnapshotActions(vault);

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (pending) return;
    const form = event.currentTarget;
    const data = new FormData(form);
    const link = String(data.get("link") ?? "");
    const passphrase = String(data.get("passphrase") ?? "") || null;
    form.reset();
    setReceipt(undefined);
    setError(undefined);
    setPending(true);
    try {
      setReceipt(await actions.receive(action, link, passphrase));
    } catch (failure) {
      setError(failure);
    } finally {
      setPending(false);
    }
  }

  const ready = receipt?.kind === "requested" ? receipt.status.ready_ms : null;
  const readyTime = ready === null ? "" : new Date(ready).toLocaleString();
  return (
    <form className="space-y-3" onSubmit={submit}>
      <fieldset className="space-y-3" disabled={pending}>
        <legend className="sr-only">
          <Trans>Receive a snapshot</Trans>
        </legend>
        <label className="block space-y-1">
          <span>
            <Trans>Action</Trans>
          </span>
          <select
            className="block min-h-9 w-full rounded-md border bg-background px-2"
            value={action}
            onChange={(event) => {
              const next = event.target.value;
              if (next === "open" || next === "request" || next === "claim") setAction(next);
              setError(undefined);
              setReceipt(undefined);
            }}
          >
            <option value="open">{t`Open item link`}</option>
            <option value="request">{t`Request emergency access`}</option>
            <option value="claim">{t`Claim emergency snapshot`}</option>
          </select>
        </label>
        <label className="block space-y-1" htmlFor={`${formId}-link`}>
          <span>
            <Trans>Share link</Trans>
          </span>
          <Input
            id={`${formId}-link`}
            name="link"
            type="password"
            autoComplete="off"
            maxLength={2048}
            required
          />
        </label>
        {action === "open" && (
          <label className="block space-y-1" htmlFor={`${formId}-passphrase`}>
            <span>
              <Trans>Passphrase, if provided</Trans>
            </span>
            <Input
              id={`${formId}-passphrase`}
              name="passphrase"
              type="password"
              autoComplete="off"
              maxLength={1024}
            />
          </label>
        )}
        <Button type="submit" disabled={pending}>
          {action === "request" ? <Trans>Request access</Trans> : <Trans>Save to this vault</Trans>}
        </Button>
      </fieldset>
      <ErrorText error={error} />
      {receipt?.kind === "saved" && (
        <p role="status">
          <Trans>Saved {receipt.items} item(s) to this vault.</Trans>
        </p>
      )}
      {readyTime && (
        <p role="status">
          <Trans>
            Access is ready at {readyTime} unless the owner revokes it. Tell the owner you requested
            access.
          </Trans>
        </p>
      )}
    </form>
  );
}
