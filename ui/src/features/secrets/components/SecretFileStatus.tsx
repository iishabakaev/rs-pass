import { Trans } from "@lingui/react/macro";
import type { SecretFileAction } from "@/lib/backend";

export function SecretFileStatus({ action }: { action?: SecretFileAction }) {
  return (
    <p role="status">
      {action === "exec_env" || action === "exec_file" || action === "exec_fifo" ? (
        <Trans>Command completed successfully.</Trans>
      ) : action === "edit" ? (
        <Trans>Edited encrypted file saved.</Trans>
      ) : action === "replace_recipients" ? (
        <Trans>File with replaced recipients saved.</Trans>
      ) : action === "import_ansible" ? (
        <Trans>Imported encrypted file saved.</Trans>
      ) : action === "rotate" ? (
        <Trans>Rotated file saved.</Trans>
      ) : action === "decrypt" ? (
        <Trans>Decrypted file saved.</Trans>
      ) : (
        <Trans>Encrypted file saved.</Trans>
      )}
    </p>
  );
}
