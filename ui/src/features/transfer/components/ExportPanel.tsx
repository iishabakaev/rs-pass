import { Plural, Trans, useLingui } from "@lingui/react/macro";
import { type ReactNode, useState } from "react";
import { ErrorText } from "@/components/ErrorText";
import { PasswordInput } from "@/components/PasswordInput";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Label } from "@/components/ui/label";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { VaultSelect } from "@/components/VaultSelect";
import type { ExportFormat, ExportResult } from "@/lib/backend";
import { useVaultChoice } from "@/lib/vaults";
import { useExport } from "../hooks/useExport";
import { NativeExportForm } from "./NativeExportForm";
import { PlaintextExportButton } from "./PlaintextExportButton";
import { WarningList } from "./WarningList";

export function ExportPanel({
  renderStrength,
}: {
  renderStrength?: (password: string) => ReactNode;
}) {
  const { t } = useLingui();
  const choice = useVaultChoice();
  const [master, setMaster] = useState("");
  const flow = useExport(master, choice.vault);
  const run = async (format: ExportFormat, password: string | null) => {
    const done = await flow.run(format, password);
    if (done) setMaster("");
    return done;
  };
  return (
    <Card>
      <CardHeader>
        <CardTitle>
          <Trans>Export</Trans>
        </CardTitle>
        <CardDescription>
          <Trans>All items outside trash.</Trans>
        </CardDescription>
      </CardHeader>
      <CardContent className="flex flex-col gap-4">
        {choice.many && (
          <div className="w-72">
            <VaultSelect
              label={t`Vault to export`}
              vaults={choice.vaults}
              value={choice.vault}
              onChange={choice.setVault}
            />
          </div>
        )}
        <MasterPasswordField value={master} onChange={setMaster} />
        <ExportFormatTabs
          disabled={flow.pending || !master}
          renderStrength={renderStrength}
          run={run}
        />
        <ErrorText error={flow.error} />
        {flow.result && <ExportResultView result={flow.result} />}
      </CardContent>
    </Card>
  );
}

function MasterPasswordField({
  value,
  onChange,
}: {
  value: string;
  onChange: (value: string) => void;
}) {
  return (
    <div className="flex w-72 flex-col gap-2">
      <Label htmlFor="export-master">
        <Trans>Master password</Trans>
      </Label>
      <PasswordInput
        id="export-master"
        autoComplete="current-password"
        value={value}
        onChange={(e) => onChange(e.target.value)}
      />
      <p className="text-xs text-muted-foreground">
        <Trans>Required for every export.</Trans>
      </p>
    </div>
  );
}

function ExportFormatTabs({
  disabled,
  renderStrength,
  run,
}: {
  disabled: boolean;
  renderStrength?: (password: string) => ReactNode;
  run: (format: ExportFormat, password: string | null) => Promise<boolean>;
}) {
  return (
    <Tabs defaultValue="native">
      <TabsList className="max-w-full flex-wrap group-data-horizontal/tabs:h-auto max-md:group-data-horizontal/tabs:h-auto">
        <TabsTrigger value="native">
          <Trans>Encrypted (recommended)</Trans>
        </TabsTrigger>
        <TabsTrigger value="csv">
          <Trans>CSV (unencrypted)</Trans>
        </TabsTrigger>
        <TabsTrigger value="cxf">
          <Trans>CXF (unencrypted)</Trans>
        </TabsTrigger>
      </TabsList>
      <TabsContent value="native" className="pt-4">
        <NativeExportForm
          disabled={disabled}
          renderStrength={renderStrength}
          onExport={(password) => run("native", password)}
        />
      </TabsContent>
      {(["csv", "cxf"] as const).map((format) => (
        <TabsContent key={format} value={format} className="pt-4">
          <PlaintextExportButton
            format={format}
            disabled={disabled}
            onConfirm={() => void run(format, null)}
          />
        </TabsContent>
      ))}
    </Tabs>
  );
}

function ExportResultView({ result }: { result: ExportResult }) {
  const { count, file_name: fileName, warnings } = result;
  return (
    <div role="status" className="flex flex-col gap-3 text-sm">
      <p>
        <Plural
          value={count}
          one={`Exported # item to ${fileName}`}
          other={`Exported # items to ${fileName}`}
        />
      </p>
      <WarningList warnings={warnings} />
    </div>
  );
}
