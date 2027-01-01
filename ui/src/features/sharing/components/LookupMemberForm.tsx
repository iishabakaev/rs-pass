import { Trans, useLingui } from "@lingui/react/macro";
import { type FormEvent, useId, useState } from "react";
import { ErrorText } from "@/components/ErrorText";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { backend, type MemberKeyView } from "@/lib/backend";
import { useSecretAction } from "@/lib/secret-action";

export function LookupMemberForm({
  vault,
  onFound,
  onBack,
}: {
  vault: string;
  onFound: (member: MemberKeyView) => void;
  onBack: () => void;
}) {
  const { t } = useLingui();
  const id = useId();
  const action = useSecretAction((email: string) => backend.vaultDirectoryLookup(vault, email));
  const [status, setStatus] = useState<"not_found" | "unavailable" | null>(null);
  async function lookup(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const email = new FormData(event.currentTarget).get("email")?.toString() ?? "";
    setStatus(null);
    const result = await action.run(email);
    if (!result.ok) return;
    if (result.value.status === "found") onFound(result.value.member);
    else setStatus(result.value.status);
  }
  return (
    <form className="flex flex-col gap-2" onSubmit={(event) => void lookup(event)}>
      <Label htmlFor={id}>{t`Exact email address`}</Label>
      <Input id={id} name="email" type="email" autoComplete="off" maxLength={254} required />
      <p className="text-xs text-muted-foreground">
        <Trans>The vault’s configured directory receives this address when you search.</Trans>
      </p>
      <p className="text-sm" role="status">
        {status === "not_found" && <Trans>No discoverable account matches this email.</Trans>}
        {status === "unavailable" && <Trans>The configured server has no account directory.</Trans>}
      </p>
      <ErrorText error={action.error} />
      <div className="flex flex-wrap gap-2">
        <Button type="submit" disabled={action.pending}>
          <Trans>Look up member</Trans>
        </Button>
        <Button type="button" variant="outline" disabled={action.pending} onClick={onBack}>
          <Trans>Use member key</Trans>
        </Button>
      </div>
    </form>
  );
}
