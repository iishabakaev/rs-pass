import { Trans, useLingui } from "@lingui/react/macro";
import { UsersIcon } from "lucide-react";
import { IconButton } from "@/components/IconButton";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogHeader,
  DialogTitle,
  DialogTrigger,
} from "@/components/ui/dialog";
import type { VaultSummary } from "@/lib/backend";
import { SharingPanel } from "./SharingPanel";

/** Members and invites of one vault; the personal vault is never shared. */
export function SharingDialog({
  vault,
  open,
  onOpenChange,
}: {
  vault: VaultSummary;
  open: boolean;
  onOpenChange: (open: boolean) => void;
}) {
  const { t } = useLingui();
  if (vault.personal) return null;
  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogTrigger
        render={<IconButton variant="ghost" size="icon-sm" label={t`Sharing for ${vault.name}`} />}
      >
        <UsersIcon />
      </DialogTrigger>
      <DialogContent className="max-h-[calc(100dvh-2rem)] min-w-0 overflow-x-hidden overflow-y-auto sm:max-w-md">
        <DialogHeader>
          <DialogTitle>
            <Trans>Sharing: {vault.name}</Trans>
          </DialogTitle>
          <DialogDescription>
            <Trans>
              Members open this vault with their own account. Owners manage members, editors change
              items, viewers only read.
            </Trans>
          </DialogDescription>
        </DialogHeader>
        <SharingPanel vault={vault} />
      </DialogContent>
    </Dialog>
  );
}
