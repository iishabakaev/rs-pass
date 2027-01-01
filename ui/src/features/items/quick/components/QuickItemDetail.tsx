import { Trans, useLingui } from "@lingui/react/macro";
import { ChevronLeftIcon } from "lucide-react";
import { type KeyboardEvent, useEffect, useRef } from "react";
import { ErrorText } from "@/components/ErrorText";
import { IconButton } from "@/components/IconButton";
import { Button } from "@/components/ui/button";
import { FieldRow } from "@/features/items/components/FieldRow";
import { KindIcon } from "@/features/items/components/KindIcon";
import { backend, type QuickDetail } from "@/lib/backend";
import { useQuickDetail } from "../api/detail";
import { useQuickDetailRows } from "../hooks/useQuickDetailRows";

interface QuickItemDetailProps {
  id: string;
  onBack: () => void;
}

/** Details in place of the list: no secret values, copy buttons; Esc or ← goes back. */
export function QuickItemDetail({ id, onBack }: QuickItemDetailProps) {
  const { t } = useLingui();
  const { data, error } = useQuickDetail(id);
  const section = useRef<HTMLElement>(null);
  // Keys go here once the list is gone; not the back button, whose tooltip covers a field.
  useEffect(() => section.current?.focus(), []);
  const onKeyDown = (e: KeyboardEvent) => {
    if (e.key === "Escape" || e.key === "ArrowLeft") {
      e.preventDefault();
      onBack();
    }
  };

  return (
    <section
      ref={section}
      tabIndex={-1}
      aria-label={data?.title ?? t`Item`}
      className="flex min-h-0 flex-1 flex-col outline-none"
      onKeyDown={onKeyDown}
    >
      <div className="flex items-center gap-2 border-b p-2" data-tauri-drag-region>
        <IconButton variant="ghost" size="icon-sm" label={t`Back to the list`} onClick={onBack}>
          <ChevronLeftIcon />
        </IconButton>
        {data && <KindIcon kind={data.kind} />}
        <h1 className="min-w-0 flex-1 truncate font-medium">{data?.title}</h1>
      </div>
      <ErrorText error={error} />
      {data && <QuickFields detail={data} />}
      <div className="border-t p-2">
        <Button variant="ghost" size="sm" onClick={() => void backend.quickOpenMain()}>
          <Trans>Open rs-pass</Trans>
        </Button>
      </div>
    </section>
  );
}

function QuickFields({ detail }: { detail: QuickDetail }) {
  const { t } = useLingui();
  const rows = useQuickDetailRows(detail);
  if (rows.length === 0) {
    return (
      <p className="flex-1 px-4 py-6 text-center text-sm text-muted-foreground">
        <Trans>The fields of this item are shown in rs-pass only.</Trans>
      </p>
    );
  }
  return (
    <dl className="min-h-0 flex-1 overflow-y-auto">
      {rows.map((row) => (
        <FieldRow key={row.key} label={row.label} mono={row.mono} onCopy={row.copy}>
          {row.value ?? (
            <>
              <span aria-hidden>••••••••••••</span>
              <span className="sr-only">{t`Hidden`}</span>
            </>
          )}
        </FieldRow>
      ))}
    </dl>
  );
}
