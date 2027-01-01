import { Trans, useLingui } from "@lingui/react/macro";
import { FileUpIcon } from "lucide-react";
import { ErrorText } from "@/components/ErrorText";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { FieldDescription } from "@/components/ui/field";
import { VaultSelect } from "@/components/VaultSelect";
import { usePlatform } from "@/lib/platform";
import { useVaultChoice } from "@/lib/vaults";
import { useCredentialExchangeStatus } from "../api/exchange";
import { useImport } from "../hooks/useImport";
import { ImportForm } from "./ImportForm";
import { ImportResultView } from "./ImportResultView";

export function ImportPanel() {
  const { t } = useLingui();
  const choice = useVaultChoice(undefined, { writableOnly: true });
  const flow = useImport(choice.vault);
  const pending = useCredentialExchangeStatus().data === true;
  const desktop = usePlatform() === "desktop";

  return (
    <Card>
      <CardHeader>
        <CardTitle>
          <Trans>Import</Trans>
        </CardTitle>
        <CardDescription>
          <Trans>
            Bitwarden, 1Password, KeePass, browser CSV, CXF or an rs-pass export. Preview shows what
            is new and which logins you already have.
          </Trans>
        </CardDescription>
      </CardHeader>
      <CardContent className="flex flex-col gap-4">
        {choice.many && (
          <VaultSelect
            label={t`Import into vault`}
            vaults={choice.vaults}
            value={choice.vault}
            disabled={flow.pending}
            onChange={(vault) => {
              choice.setVault(vault);
              flow.resetPreview();
            }}
          />
        )}
        <FileChoice onPick={flow.pickFile} disabled={flow.pending} droppable={desktop} />
        {pending && (
          <Button
            className="self-start"
            disabled={flow.pending}
            onClick={() => void flow.receiveCredentials()}
          >
            <Trans>Receive credentials</Trans>
          </Button>
        )}
        {flow.file && <ImportForm flow={flow} file={flow.file} />}
        <ErrorText error={flow.error} />
        {flow.result && <ImportResultView result={flow.result} />}
      </CardContent>
    </Card>
  );
}

function FileChoice({
  onPick,
  disabled,
  droppable,
}: {
  onPick: () => void;
  disabled: boolean;
  droppable: boolean;
}) {
  return (
    <div className="flex flex-col gap-2">
      <Button variant="outline" className="self-start" onClick={onPick} disabled={disabled}>
        <FileUpIcon />
        <Trans>Choose file…</Trans>
      </Button>
      {droppable && (
        <FieldDescription>
          <Trans>or drop the file anywhere in this window</Trans>
        </FieldDescription>
      )}
    </div>
  );
}
