import { Trans, useLingui } from "@lingui/react/macro";
import { Link } from "@tanstack/react-router";
import type { ReactNode } from "react";
import { toast } from "sonner";
import { Section } from "@/components/Section";
import { Button } from "@/components/ui/button";
import type { HealthFinding, ItemSummary } from "@/lib/backend";
import { toastError } from "@/lib/backend-errors";
import { useWritableVaultIds } from "@/lib/vaults";
import { useDismissFinding } from "../api/health";

interface Finding {
  item: ItemSummary;
  detail?: ReactNode;
}

interface FindingListProps {
  title: ReactNode;
  description: ReactNode;
  findings: Finding[];
  /** What "Dismiss" hides on each item. */
  finding: HealthFinding;
}

export function FindingList({ title, description, findings, finding }: FindingListProps) {
  const { t } = useLingui();
  const dismiss = useDismissFinding();
  const writableVaults = useWritableVaultIds();
  if (findings.length === 0) return null;
  const dismissFor = ({ id, title: name }: ItemSummary) =>
    dismiss.mutateAsync({ item: id, finding, on: true }).then(() => {
      toast(t`Dismissed for ${name}`, {
        description: t`Hidden until you use “Restore dismissed” below.`,
        action: {
          label: t`Undo`,
          onClick: () => dismiss.mutateAsync({ item: id, finding, on: false }).catch(toastError),
        },
        duration: 8000,
      });
    }, toastError);
  return (
    <Section title={title} description={description} as="ul">
      {findings.map(({ item, detail }) => (
        <FindingRow
          key={item.id}
          item={item}
          detail={detail}
          disabled={dismiss.isPending || !writableVaults.has(item.vault_id)}
          onDismiss={() => dismissFor(item)}
        />
      ))}
    </Section>
  );
}

interface FindingRowProps extends Finding {
  disabled: boolean;
  onDismiss: () => void;
}

function FindingRow({ item, detail, disabled, onDismiss }: FindingRowProps) {
  const { t } = useLingui();
  const name = item.title;
  return (
    <li className="flex items-center">
      <Link
        to="/items/$itemId"
        params={{ itemId: item.id }}
        className="flex min-w-0 flex-1 items-center gap-3 px-4 py-2.5 text-sm outline-none hover:bg-accent focus-visible:ring-2 focus-visible:ring-ring"
      >
        <span className="min-w-0 flex-1">
          <span className="block truncate font-medium">{item.title}</span>
          {item.subtitle && (
            <span className="block truncate text-xs text-muted-foreground">{item.subtitle}</span>
          )}
        </span>
        {detail && <span className="shrink-0 text-xs text-muted-foreground">{detail}</span>}
      </Link>
      <Button
        variant="ghost"
        size="sm"
        className="mx-2 shrink-0"
        aria-label={t`Dismiss for ${name}`}
        disabled={disabled}
        onClick={onDismiss}
      >
        <Trans>Dismiss</Trans>
      </Button>
    </li>
  );
}
