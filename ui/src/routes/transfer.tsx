import { Trans } from "@lingui/react/macro";
import { createFileRoute } from "@tanstack/react-router";
import { Page } from "@/components/Page";
import { StrengthMeter } from "@/features/generator/components/StrengthMeter";
import { useCredentialExchangeStatus } from "@/features/transfer/api/exchange";
import { CredentialExchangeExport } from "@/features/transfer/components/CredentialExchangeExport";
import { ExportPanel } from "@/features/transfer/components/ExportPanel";
import { ImportPanel } from "@/features/transfer/components/ImportPanel";
import { usePlatform } from "@/lib/platform";

export const Route = createFileRoute("/transfer")({ component: TransferRoute });

function TransferRoute() {
  const desktop = usePlatform() === "desktop";
  const exchange = typeof useCredentialExchangeStatus().data === "boolean";
  return (
    <Page>
      <h1 className="max-md:hidden text-xl font-semibold">
        {desktop ? <Trans>Import & export</Trans> : <Trans>Import</Trans>}
      </h1>
      <ImportPanel />
      {exchange && <CredentialExchangeExport />}
      {desktop && (
        <ExportPanel renderStrength={(password) => <StrengthMeter password={password} />} />
      )}
    </Page>
  );
}
