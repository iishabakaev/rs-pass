import { Trans, useLingui } from "@lingui/react/macro";
import { CopyIcon, EyeIcon, EyeOffIcon, Trash2Icon } from "lucide-react";
import { ErrorText } from "@/components/ErrorText";
import { IconButton } from "@/components/IconButton";
import { Section } from "@/components/Section";
import { Button } from "@/components/ui/button";
import { useClearGeneratorHistory, useGeneratorHistory } from "../api/history";
import { useRevealedHistoryValue } from "../hooks/useRevealedHistoryValue";

/** Recently used generated values (copied or put into an item), this device only. Masked:
 * copy and reveal go by id through Rust and its secret-access limits. */
export function GeneratorHistory() {
  const history = useGeneratorHistory();
  const clear = useClearGeneratorHistory();
  const { reveal, copy, hide, shownId, showValue } = useRevealedHistoryValue(history.data);
  const entries = history.data ?? [];

  return (
    <Section
      title={<Trans>Recently used</Trans>}
      action={
        entries.length > 0 && (
          <ClearHistoryButton
            pending={clear.isPending}
            onClear={() => {
              hide();
              clear.mutate();
            }}
          />
        )
      }
    >
      {(history.error || clear.error) && (
        <div className="px-4 py-3">
          <ErrorText error={history.error ?? clear.error} />
        </div>
      )}
      {history.data?.length === 0 && (
        <p className="px-4 py-3 text-muted-foreground">
          <Trans>Nothing yet. Copied or used values appear here.</Trans>
        </p>
      )}
      {entries.length > 0 && (
        <ul className="divide-y">
          {entries.map((e) => (
            <HistoryRow
              key={e.id}
              entry={e}
              shown={shownId === e.id ? showValue : null}
              onReveal={reveal}
              onCopy={copy}
              onHide={hide}
            />
          ))}
        </ul>
      )}
    </Section>
  );
}

function ClearHistoryButton({ pending, onClear }: { pending: boolean; onClear: () => void }) {
  return (
    <Button variant="ghost" size="sm" disabled={pending} onClick={onClear}>
      <Trash2Icon />
      <Trans>Clear history</Trans>
    </Button>
  );
}

type HistoryEntry = NonNullable<ReturnType<typeof useGeneratorHistory>["data"]>[number];

interface HistoryRowProps {
  entry: HistoryEntry;
  shown: ((node: HTMLSpanElement | null) => void) | null;
  onReveal: (id: string) => void;
  onCopy: (id: string) => void;
  onHide: () => void;
}

function HistoryRow({ entry: e, shown, onReveal, onCopy, onHide }: HistoryRowProps) {
  const { t, i18n } = useLingui();
  const when =
    e.at === null ? null : i18n.date(new Date(e.at), { dateStyle: "medium", timeStyle: "short" });
  const n = e.index + 1;
  const { length, score } = e;
  return (
    <li className="flex items-center gap-3 px-4 py-2">
      <span className="min-w-0 flex-1">
        <span className="block font-mono text-sm break-all">
          {shown ? <span ref={shown} /> : "••••••••"}
        </span>
        <span className="block text-xs text-muted-foreground">
          <Trans>
            {length} characters, strength {score}/4
          </Trans>
          {when && ` · ${when}`}
        </span>
      </span>
      <IconButton
        variant="ghost"
        size="icon-sm"
        label={shown ? t`Hide value ${n}` : t`Reveal value ${n}`}
        onClick={() => (shown ? onHide() : void onReveal(e.id))}
      >
        {shown ? <EyeOffIcon /> : <EyeIcon />}
      </IconButton>
      <IconButton
        variant="ghost"
        size="icon-sm"
        label={t`Copy value ${n}`}
        onClick={() => onCopy(e.id)}
      >
        <CopyIcon />
      </IconButton>
    </li>
  );
}
