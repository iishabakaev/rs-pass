import { Trans, useLingui } from "@lingui/react/macro";
import { type FormEvent, useId, useState } from "react";
import { ErrorText } from "@/components/ErrorText";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { useSnapshotActions, useSnapshotItems } from "../api/snapshots";
import { SnapshotIssueFields } from "./SnapshotIssueFields";

export function SnapshotIssueForm({ vault }: { vault: string }) {
  const { t } = useLingui();
  const formId = useId();
  const [mode, setMode] = useState<"link" | "emergency" | "escrow">("link");
  const [pending, setPending] = useState(false);
  const [error, setError] = useState<unknown>();
  const [issued, setIssued] = useState("");
  const items = useSnapshotItems(vault, mode !== "escrow");
  const actions = useSnapshotActions(vault);
  const isEmergency = mode !== "link";
  const wholeVault = mode === "escrow";

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (pending) return;
    const form = event.currentTarget;
    const data = new FormData(form);
    const value = (name: string) => String(data.get(name) ?? "");
    const ids = data.getAll("item").map(String);
    const purpose = isEmergency
      ? {
          kind: "emergency" as const,
          contact_key: value("contact"),
          safety_number: value("safety"),
          delay_hours: Number(value("delay")),
          whole_vault: wholeVault,
        }
      : { kind: "link" as const, openings: Number(value("openings")) };
    setPending(true);
    setError(undefined);
    setIssued("");
    for (const input of form.querySelectorAll<HTMLInputElement>("input[type=password]")) {
      input.value = "";
    }
    try {
      const id = await actions.issue(
        { items: ids, purpose, expires_hours: Number(value("expiry")) },
        value("passphrase") || null,
        value("password"),
      );
      setIssued(id);
      form.reset();
    } catch (failure) {
      setError(failure);
    } finally {
      setPending(false);
    }
  }

  return (
    <form onSubmit={submit} className="space-y-3">
      <fieldset className="space-y-3" disabled={pending}>
        <legend className="mb-2 font-medium">
          <Trans>Create a share</Trans>
        </legend>
        <label className="block space-y-1">
          <span>
            <Trans>Access type</Trans>
          </span>
          <select
            className="block min-h-9 w-full rounded-md border bg-background px-2"
            value={mode}
            onChange={(event) => {
              const next = event.target.value;
              if (next === "link" || next === "emergency" || next === "escrow") setMode(next);
              setIssued("");
              setError(undefined);
            }}
          >
            <option value="link">{t`Expiring item link`}</option>
            <option value="emergency">{t`Emergency access to selected items`}</option>
            <option value="escrow">{t`Emergency access to the whole vault`}</option>
          </select>
        </label>
        {wholeVault ? (
          <p className="text-muted-foreground">
            <Trans>
              The issuing device refreshes access to current vault contents when it syncs.
              Counter-based codes are excluded.
            </Trans>
          </p>
        ) : (
          <p className="text-muted-foreground">
            <Trans>
              Snapshots exclude attachments, password history, passkeys and counter-based codes.
            </Trans>
          </p>
        )}
        {!wholeVault && (
          <fieldset
            className="max-h-44 space-y-1 overflow-y-auto rounded-md border px-2 pb-2"
            key={mode}
          >
            <legend className="px-1">
              <Trans>Items to send</Trans>
            </legend>
            <ErrorText error={items.error} />
            {items.isPending && (
              <p>
                <Trans>Loading items…</Trans>
              </p>
            )}
            {items.data?.length === 0 && (
              <p>
                <Trans>This vault has no active items.</Trans>
              </p>
            )}
            {items.data?.map((item) => (
              <label key={item.id} className="flex items-start gap-2 py-1">
                <input
                  className="mt-0.5 size-4 shrink-0 accent-primary"
                  type={isEmergency ? "checkbox" : "radio"}
                  name="item"
                  value={item.id}
                  required={!isEmergency}
                />
                <span className="min-w-0 break-words">{item.title}</span>
              </label>
            ))}
          </fieldset>
        )}
        <SnapshotIssueFields emergency={isEmergency} key={mode} />
        <label className="block space-y-1" htmlFor={`${formId}-password`}>
          <span>
            <Trans>Master password</Trans>
          </span>
          <Input
            id={`${formId}-password`}
            name="password"
            type="password"
            autoComplete="current-password"
            required
          />
        </label>
        <Button type="submit" disabled={(!wholeVault && !items.data?.length) || pending}>
          <Trans>Create and copy link</Trans>
        </Button>
      </fieldset>
      <ErrorText error={error} />
      {issued && (
        <p role="status">
          <Trans>Link copied. Send it privately. Share ID {issued}.</Trans>
        </p>
      )}
    </form>
  );
}
