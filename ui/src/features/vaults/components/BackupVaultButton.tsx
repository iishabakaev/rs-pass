import { useLingui } from "@lingui/react/macro";
import { HardDriveDownloadIcon } from "lucide-react";
import { toast } from "sonner";
import { IconButton } from "@/components/IconButton";
import { toastError } from "@/lib/backend-errors";
import { useBackupVault } from "../api/vaults";

export function BackupVaultButton({ id, name }: { id: string; name: string }) {
  const { t } = useLingui();
  const backup = useBackupVault();
  return (
    <IconButton
      variant="ghost"
      size="icon-sm"
      label={t`Back up ${name}`}
      disabled={backup.isPending}
      onClick={() =>
        backup.mutate(id, {
          onError: toastError,
          onSuccess: (file) => {
            if (file) toast.success(t`Backup saved as ${file}`);
          },
        })
      }
    >
      <HardDriveDownloadIcon />
    </IconButton>
  );
}
