import { Trans, useLingui } from "@lingui/react/macro";
import { useId, useState } from "react";
import { ErrorText } from "@/components/ErrorText";
import { Button } from "@/components/ui/button";
import { useOnServer, useServiceAccounts } from "../../api/service";
import { AccessLogDialog } from "./AccessLogDialog";
import { AddServiceAccountDialog } from "./AddServiceAccountDialog";
import { CreateServiceAccountDialog } from "./CreateServiceAccountDialog";
import { ServiceAccountRow } from "./ServiceAccountRow";

type Open = "create" | "add" | "log" | null;

/** Owners: machine access to this vault and who read what (`machine-secrets.md`). */
export function ServiceAccountsSection({ vault, name }: { vault: string; name: string }) {
  const { t } = useLingui();
  const id = useId();
  const onServer = useOnServer(vault);
  const accounts = useServiceAccounts(vault, onServer.data === true);
  const [open, setOpen] = useState<Open>(null);
  const dialog = (which: Exclude<Open, null>) => ({
    open: open === which,
    onOpenChange: (next: boolean) => setOpen(next ? which : null),
  });
  return (
    <section aria-labelledby={`${id}-title`} className="flex flex-col gap-2">
      <h3 id={`${id}-title`} className="font-medium">
        <Trans>Service accounts</Trans>
      </h3>
      {onServer.data === false ? (
        <p className="text-muted-foreground">
          <Trans>
            Service accounts and the access log need a sync server: connect this vault to one in
            Settings → Sync.
          </Trans>
        </p>
      ) : (
        <>
          <ErrorText error={onServer.error ?? accounts.error} />
          {accounts.data && accounts.data.length > 0 && (
            <ul aria-label={t`Service accounts`} className="divide-y">
              {accounts.data.map((a) => (
                <ServiceAccountRow key={a.user_id} vault={vault} account={a} />
              ))}
            </ul>
          )}
          <ServiceAccountActions onOpen={setOpen} />
          <CreateServiceAccountDialog vault={vault} {...dialog("create")} />
          <AddServiceAccountDialog vault={vault} {...dialog("add")} />
          <AccessLogDialog vault={vault} name={name} {...dialog("log")} />
        </>
      )}
    </section>
  );
}

function ServiceAccountActions({ onOpen }: { onOpen: (which: Exclude<Open, null>) => void }) {
  return (
    <div className="flex flex-wrap gap-2">
      <Button variant="outline" size="sm" onClick={() => onOpen("create")}>
        <Trans>New service account…</Trans>
      </Button>
      <Button variant="outline" size="sm" onClick={() => onOpen("add")}>
        <Trans>Add existing…</Trans>
      </Button>
      <Button variant="outline" size="sm" onClick={() => onOpen("log")}>
        <Trans>Access log…</Trans>
      </Button>
    </div>
  );
}
