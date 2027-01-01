import { Trans, useLingui } from "@lingui/react/macro";
import { useId, useState } from "react";
import { ErrorText } from "@/components/ErrorText";
import { OptionSelect } from "@/components/OptionSelect";
import { Section } from "@/components/Section";
import { SectionContent } from "@/components/SectionContent";
import { Button } from "@/components/ui/button";
import { Label } from "@/components/ui/label";
import { Textarea } from "@/components/ui/textarea";
import { VaultSelect } from "@/components/VaultSelect";
import type { SecretFileAction, SecretFileCommand, SecretFileFormat } from "@/lib/backend";
import { usePlatform } from "@/lib/platform";
import { useVaultChoice } from "@/lib/vaults";
import { useSecretFileTransform } from "../api/secrets";
import { AnsibleImport } from "./AnsibleImport";
import { EnvironmentCommand } from "./EnvironmentCommand";
import { ExternalEditor } from "./ExternalEditor";
import { FileCommand } from "./FileCommand";
import { FileKeyRotation } from "./FileKeyRotation";
import { RecipientReplacement } from "./RecipientReplacement";
import { ReferenceResolution } from "./ReferenceResolution";
import { SecretFileStatus } from "./SecretFileStatus";

export function SecretFilesSettings() {
  const { t } = useLingui();
  const platform = usePlatform();
  const formatId = useId();
  const recipientsId = useId();
  const { vaults, vault, setVault } = useVaultChoice();
  const [format, setFormat] = useState<SecretFileFormat | "auto">("auto");
  const [recipients, setRecipients] = useState("");
  const [resolve, setResolve] = useState(false);
  const [crossVault, setCrossVault] = useState(false);
  const transform = useSecretFileTransform();
  const options = [
    { value: "auto" as const, label: t`Detect from source name` },
    { value: "json" as const, label: "JSON" },
    { value: "yaml" as const, label: "YAML" },
    { value: "toml" as const, label: "TOML" },
    { value: "env" as const, label: ".env" },
    { value: "ini" as const, label: "INI" },
    { value: "binary" as const, label: t`Whole file` },
  ];
  const run = (action: SecretFileAction, command: SecretFileCommand | null = null) => {
    if (!vault || transform.isPending) return;
    const executes = action === "exec_env" || action === "exec_file" || action === "exec_fifo";
    transform.reset();
    transform.mutate({
      vault,
      options: {
        format: format === "auto" ? null : format,
        action,
        editor: action === "edit" ? command : null,
        command: executes ? command : null,
        recipients:
          action === "encrypt" ||
          action === "replace_recipients" ||
          action === "rotate" ||
          action === "edit"
            ? recipients
            : "",
        resolve: (action === "decrypt" || executes) && resolve,
        cross_vault: (action === "decrypt" || executes) && resolve && crossVault,
      },
    });
  };

  return (
    <Section
      title={<Trans>Dev secret files</Trans>}
      description={<Trans>Choose a vault and format, then pick files in native dialogs.</Trans>}
    >
      <SectionContent className="flex flex-col gap-4">
        <VaultSelect
          label={t`Vault`}
          vaults={vaults}
          value={vault}
          disabled={transform.isPending}
          onChange={(value) => {
            transform.reset();
            setCrossVault(false);
            setVault(value);
          }}
        />
        <div className="flex flex-col gap-2">
          <Label id={formatId}>
            <Trans>File format</Trans>
          </Label>
          <OptionSelect
            labelledBy={formatId}
            value={format}
            options={options}
            disabled={transform.isPending}
            onChange={(value) => {
              transform.reset();
              setFormat(value);
            }}
          />
        </div>
        <div className="flex flex-col gap-2">
          <Label htmlFor={recipientsId}>
            <Trans>Additional encryption recipients</Trans>
          </Label>
          <Textarea
            id={recipientsId}
            aria-describedby={`${recipientsId}-help`}
            value={recipients}
            maxLength={65536}
            rows={3}
            className="max-h-48 break-all font-mono text-sm"
            spellCheck={false}
            autoComplete="off"
            disabled={transform.isPending}
            onChange={(event) => {
              transform.reset();
              setRecipients(event.target.value);
            }}
          />
          <p id={`${recipientsId}-help`} className="text-muted-foreground">
            <Trans>
              Optional: one rspk1- public key per line, up to 16 distinct keys. Verify keys through
              a trusted channel: their holders can decrypt inline values. Used for encryption,
              rotation, external editing and recipient replacement; never saved in settings. Invalid
              or duplicate keys are refused.
            </Trans>
          </p>
        </div>
        <p className="text-muted-foreground">
          <Trans>
            Encryption always includes this vault. Works offline. Maximum source and output size: 16
            MiB.
          </Trans>
        </p>
        <p className="text-muted-foreground">
          <Trans>Source files stay unchanged. Existing destination files are never replaced.</Trans>
        </p>
        <p>
          <Trans>Decryption saves a plaintext file. Keep it in a private location.</Trans>
        </p>
        <ReferenceResolution
          resolve={resolve}
          crossVault={crossVault}
          disabled={transform.isPending}
          onResolveChange={(checked) => {
            transform.reset();
            setResolve(checked);
            if (!checked) setCrossVault(false);
          }}
          onCrossVaultChange={(checked) => {
            transform.reset();
            setCrossVault(checked);
          }}
        />
        <AnsibleImport
          disabled={!vault || transform.isPending}
          onImport={() => run("import_ansible")}
        />
        <FileKeyRotation disabled={!vault || transform.isPending} onRotate={() => run("rotate")} />
        <RecipientReplacement
          disabled={!vault || transform.isPending}
          onReplace={() => run("replace_recipients")}
        />
        {platform === "desktop" && (
          <>
            <ExternalEditor
              disabled={!vault || transform.isPending}
              onEdit={(editor) => run("edit", editor)}
              onChange={() => transform.reset()}
            />
            <EnvironmentCommand
              disabled={!vault || transform.isPending || format === "binary"}
              onRun={(command) => run("exec_env", command)}
              onChange={() => transform.reset()}
            />
            <FileCommand
              disabled={!vault || transform.isPending}
              onRun={(command, fifo) => run(fifo ? "exec_fifo" : "exec_file", command)}
              onChange={() => transform.reset()}
            />
          </>
        )}
        <div className="flex flex-wrap gap-2">
          <Button disabled={!vault || transform.isPending} onClick={() => run("encrypt")}>
            <Trans>Encrypt file…</Trans>
          </Button>
          <Button
            variant="outline"
            disabled={!vault || transform.isPending}
            onClick={() => run("decrypt")}
          >
            <Trans>Decrypt file…</Trans>
          </Button>
        </div>
        <ErrorText error={transform.error} />
        {transform.data === true && (
          <SecretFileStatus action={transform.variables?.options.action} />
        )}
      </SectionContent>
    </Section>
  );
}
