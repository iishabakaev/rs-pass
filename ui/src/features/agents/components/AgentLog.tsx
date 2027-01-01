import { Trans, useLingui } from "@lingui/react/macro";
import { ErrorText } from "@/components/ErrorText";
import { Section } from "@/components/Section";
import { Button } from "@/components/ui/button";
import type { AgentLogEntry } from "@/lib/backend";
import { useAgentLog, useClearAgentLog } from "../api/agents";

/** Every approved or denied use, newest first; this device only, never values. */
export function AgentLog() {
  const log = useAgentLog();
  const clear = useClearAgentLog();
  const entries = log.data ?? [];
  return (
    <Section
      title={<Trans>Recent use</Trans>}
      action={
        entries.length > 0 && (
          <Button
            variant="ghost"
            size="sm"
            disabled={clear.isPending}
            onClick={() => clear.mutate()}
          >
            <Trans>Clear</Trans>
          </Button>
        )
      }
      as={entries.length > 0 ? "ul" : "div"}
    >
      {(log.error || clear.error) && (
        <div className="px-4 py-3">
          <ErrorText error={log.error ?? clear.error} />
        </div>
      )}
      {log.isSuccess && entries.length === 0 && (
        <p className="px-4 py-3 text-muted-foreground">
          <Trans>No agent has used a secret yet.</Trans>
        </p>
      )}
      {entries.map((e, i) => (
        <LogRow key={`${e.at}-${i}`} entry={e} />
      ))}
    </Section>
  );
}

function LogRow({ entry }: { entry: AgentLogEntry }) {
  const { t, i18n } = useLingui();
  const tool =
    { run: t`ran a command`, create: t`saved a password`, fill: t`requested browser fill` }[
      entry.tool
    ] ?? entry.tool;
  const item = entry.item_title ?? t`an item not on this device or locked`;
  return (
    <li className="flex items-baseline justify-between gap-4 px-4 py-2 text-sm">
      <span className="min-w-0">
        <span className="font-medium">{entry.agent}</span> {tool}: {item}
        {entry.vault_name && <span className="text-muted-foreground"> ({entry.vault_name})</span>}
        {!entry.allowed && (
          <span className="ms-2 text-destructive">
            <Trans>denied</Trans>
          </span>
        )}
      </span>
      <time dateTime={entry.at} className="shrink-0 text-xs text-muted-foreground">
        {i18n.date(entry.at, { dateStyle: "short", timeStyle: "short" })}
      </time>
    </li>
  );
}
