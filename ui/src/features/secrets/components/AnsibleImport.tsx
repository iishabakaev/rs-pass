import { Trans } from "@lingui/react/macro";
import { Button } from "@/components/ui/button";

export function AnsibleImport({ disabled, onImport }: { disabled: boolean; onImport: () => void }) {
  return (
    <div className="flex flex-col items-start gap-2">
      <p className="text-muted-foreground">
        <Trans>
          Ansible import: choose the encrypted source, a UTF-8 password file, then a new encrypted
          destination. The password file must contain one nonempty line, at most 64 KiB; a final
          newline is allowed and spaces are significant. Password scripts are not executed.
          Whole-file and inline YAML imports use one password. Unknown source extensions default to
          YAML; inline values require YAML. Output is encrypted only for this vault. Additional
          recipients are ignored and references stay unresolved. No plaintext file is created.
        </Trans>
      </p>
      <Button variant="outline" disabled={disabled} onClick={onImport}>
        <Trans>Import Ansible Vault…</Trans>
      </Button>
    </div>
  );
}
