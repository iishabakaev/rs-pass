import { Plural, Trans, useLingui } from "@lingui/react/macro";
import { useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { ErrorText } from "@/components/ErrorText";
import { PasswordInput } from "@/components/PasswordInput";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Label } from "@/components/ui/label";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import { VaultSelect } from "@/components/VaultSelect";
import { backend, type CredentialExchangeResult } from "@/lib/backend";
import { useSecretAction } from "@/lib/secret-action";
import { useVaultChoice } from "@/lib/vaults";
import { WarningList } from "./WarningList";

const ALL_PASSKEY_LOGINS = "all";

export function CredentialExchangeExport() {
  const { t } = useLingui();
  const choice = useVaultChoice();
  const filter = { vault: choice.vault, kind: "login" as const };
  const logins = useQuery({
    queryKey: ["items", "list", filter],
    queryFn: () => backend.itemList(filter),
    enabled: Boolean(choice.vault),
    select: (rows) => rows.filter((row) => row.has_passkey),
  });
  const [item, setItem] = useState(ALL_PASSKEY_LOGINS);
  const [hasPassword, setHasPassword] = useState(false);
  const [result, setResult] = useState<CredentialExchangeResult | null>(null);
  const action = useSecretAction(backend.credentialExchangeSend);
  const options = [
    { value: ALL_PASSKEY_LOGINS, label: t`All logins with passkeys` },
    ...(logins.data ?? []).map((login) => ({
      value: login.id,
      label: login.subtitle ? t`${login.title} (${login.subtitle})` : login.title,
    })),
  ];
  const canSend = Boolean(logins.data?.length) && options.some((option) => option.value === item);

  return (
    <Card>
      <CardHeader>
        <CardTitle>
          <Trans>Send passkeys</Trans>
        </CardTitle>
        <CardDescription>
          <Trans>Copy passkeys to another app on this device.</Trans>
        </CardDescription>
      </CardHeader>
      <CardContent>
        <form
          className="flex flex-col gap-4"
          onSubmit={async (event) => {
            event.preventDefault();
            if (action.pending || !choice.vault || !canSend) return;
            const form = event.currentTarget;
            const master = new FormData(form).get("master");
            if (typeof master !== "string" || !master) return;
            setResult(null);
            form.reset();
            setHasPassword(false);
            const sent = await action.run(
              master,
              choice.vault,
              item === ALL_PASSKEY_LOGINS ? null : item,
            );
            if (sent.ok) setResult(sent.value);
          }}
        >
          {choice.many && (
            <VaultSelect
              label={t`Vault to export`}
              vaults={choice.vaults}
              value={choice.vault}
              disabled={action.pending}
              onChange={(id) => {
                choice.setVault(id);
                setItem(ALL_PASSKEY_LOGINS);
              }}
            />
          )}
          <PasskeyLoginSelect
            items={options}
            value={item}
            onChange={setItem}
            disabled={action.pending}
          />
          <div className="flex max-w-sm flex-col gap-2">
            <Label htmlFor="exchange-master">
              <Trans>Master password</Trans>
            </Label>
            <PasswordInput
              id="exchange-master"
              name="master"
              autoComplete="current-password"
              required
              onChange={(event) => setHasPassword(event.target.value !== "")}
            />
          </div>
          <Button
            type="submit"
            className="self-start"
            disabled={action.pending || !canSend || !hasPassword}
          >
            <Trans>Choose destination…</Trans>
          </Button>
          {logins.data?.length === 0 && (
            <p className="text-sm text-muted-foreground">
              <Trans>No passkeys in this vault.</Trans>
            </p>
          )}
          <ErrorText error={logins.error ?? action.error} />
          {result && (
            <div role="status" className="flex flex-col gap-3 text-sm">
              <p>
                <Plural
                  value={result.passkeys}
                  _0="No passkeys could be sent."
                  one="Sent # passkey"
                  other="Sent # passkeys"
                />
              </p>
              <WarningList warnings={result.warnings} />
            </div>
          )}
        </form>
      </CardContent>
    </Card>
  );
}

function PasskeyLoginSelect({
  items,
  value,
  onChange,
  disabled,
}: {
  items: { value: string; label: string }[];
  value: string;
  onChange: (value: string) => void;
  disabled: boolean;
}) {
  return (
    <div className="flex flex-col gap-2">
      <Label id="exchange-logins">
        <Trans>Logins to send</Trans>
      </Label>
      <Select
        items={items}
        value={value}
        disabled={disabled}
        onValueChange={(next) => {
          if (typeof next === "string") onChange(next);
        }}
      >
        <SelectTrigger aria-labelledby="exchange-logins" className="w-full max-w-sm">
          <SelectValue />
        </SelectTrigger>
        <SelectContent>
          {items.map((option) => (
            <SelectItem key={option.value} value={option.value}>
              {option.label}
            </SelectItem>
          ))}
        </SelectContent>
      </Select>
    </div>
  );
}
