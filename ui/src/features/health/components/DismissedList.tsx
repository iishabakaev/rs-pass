import type { MessageDescriptor } from "@lingui/core";
import { msg } from "@lingui/core/macro";
import { Trans, useLingui } from "@lingui/react/macro";
import { useState } from "react";
import { ErrorText } from "@/components/ErrorText";
import { Button } from "@/components/ui/button";
import type { DismissedFinding, HealthFinding } from "@/lib/backend";
import { useWritableVaultIds } from "@/lib/vaults";
import { useDismissFinding } from "../api/health";

const NAMES: Record<HealthFinding, MessageDescriptor> = {
  weak: msg`Weak`,
  reused: msg`Reused password`,
  old: msg`Old`,
  missing_two_factor: msg`Missing 2FA`,
  passkey_upgrade: msg`Passkey upgrades`,
  breached: msg`Found in breaches`,
  insecure_url: msg`Not secure (http)`,
  card_expiring: msg`Card expires soon`,
  card_expired: msg`Card expired`,
};

/** "Restore dismissed": hidden findings that still hold, collapsed by default. */
export function DismissedList({ dismissed }: { dismissed: DismissedFinding[] }) {
  const { t, i18n } = useLingui();
  const [open, setOpen] = useState(false);
  const restore = useDismissFinding();
  const writableVaults = useWritableVaultIds();
  if (dismissed.length === 0) return null;
  const count = dismissed.length;
  return (
    <section className="flex flex-col gap-2">
      <Button
        variant="link"
        className="self-start px-0"
        aria-expanded={open}
        onClick={() => setOpen(!open)}
      >
        <Trans>Restore dismissed ({count})</Trans>
      </Button>
      <ErrorText error={restore.error} />
      {open && (
        <ul className="divide-y rounded-xl border bg-card">
          {dismissed.map(({ item, finding }) => {
            const name = item.title;
            return (
              <li
                key={`${item.id} ${finding}`}
                className="flex items-center gap-3 px-4 py-2 text-sm"
              >
                <span className="min-w-0 flex-1 truncate font-medium">{item.title}</span>
                <span className="shrink-0 text-xs text-muted-foreground">
                  {i18n._(NAMES[finding])}
                </span>
                <Button
                  variant="ghost"
                  size="sm"
                  aria-label={t`Restore for ${name}`}
                  disabled={restore.isPending || !writableVaults.has(item.vault_id)}
                  onClick={() => restore.mutate({ item: item.id, finding, on: false })}
                >
                  <Trans>Restore</Trans>
                </Button>
              </li>
            );
          })}
        </ul>
      )}
    </section>
  );
}
