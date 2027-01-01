import type { I18n } from "@lingui/core";
import { Trans, useLingui } from "@lingui/react/macro";
import { useId } from "react";
import { ErrorText } from "@/components/ErrorText";
import { Section } from "@/components/Section";
import { SectionContent } from "@/components/SectionContent";
import { Button } from "@/components/ui/button";
import type { SyncUsage } from "@/lib/backend";
import { useSyncUsage } from "../api/sync";

export function ServerUsage({ vault, server }: { vault: string; server: string }) {
  const usage = useSyncUsage(vault, server);
  const id = useId();
  return (
    <Section title={<Trans>Server usage</Trans>} level={3} id={id}>
      <SectionContent>
        {usage.isPending ? (
          <p role="status" className="text-muted-foreground">
            <Trans>Loading server usage…</Trans>
          </p>
        ) : usage.isError ? (
          <>
            <ErrorText error={usage.error} message={<Trans>Could not load server usage.</Trans>} />
            <Button variant="outline" disabled={usage.isFetching} onClick={() => usage.refetch()}>
              <Trans>Retry</Trans>
            </Button>
          </>
        ) : usage.data ? (
          <UsageCounters usage={usage.data} />
        ) : (
          <p className="text-muted-foreground">
            <Trans>This server does not report usage.</Trans>
          </p>
        )}
      </SectionContent>
    </Section>
  );
}

function UsageCounters({ usage }: { usage: SyncUsage }) {
  const { i18n } = useLingui();
  const stored = bytes(i18n, usage.stored_bytes);
  const quota = bytes(i18n, usage.quota_bytes);
  const count = i18n.number(usage.device_count);
  const limit = i18n.number(usage.device_limit);
  return (
    <dl className="grid gap-3">
      <div className="flex flex-wrap justify-between gap-x-4 gap-y-1">
        <dt className="text-muted-foreground">
          <Trans>Storage</Trans>
        </dt>
        <dd>
          <Trans>
            {stored} of {quota}
          </Trans>
        </dd>
      </div>
      <div className="flex flex-wrap justify-between gap-x-4 gap-y-1">
        <dt className="text-muted-foreground">
          <Trans>Registered devices</Trans>
        </dt>
        <dd>
          <Trans>
            {count} of {limit}
          </Trans>
        </dd>
      </div>
    </dl>
  );
}

function bytes(i18n: I18n, value: number): string {
  const units = ["byte", "kilobyte", "megabyte", "gigabyte", "terabyte"] as const;
  const exponent = value > 0 ? Math.min(Math.floor(Math.log10(value) / 3), units.length - 1) : 0;
  return i18n.number(value / 1000 ** exponent, {
    style: "unit",
    unit: units[exponent],
    unitDisplay: "short",
    maximumFractionDigits: 1,
  });
}
