import { Trans, useLingui } from "@lingui/react/macro";
import { LinkIcon } from "lucide-react";
import { useState } from "react";
import { IconButton } from "@/components/IconButton";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogHeader,
  DialogTitle,
  DialogTrigger,
} from "@/components/ui/dialog";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import type { VaultSummary } from "@/lib/backend";
import { useSharingTransport } from "../api/sharing";
import { SnapshotIssueForm } from "./SnapshotIssueForm";
import { SnapshotList } from "./SnapshotList";
import { SnapshotReceiveForm } from "./SnapshotReceiveForm";

export function SnapshotDialog({ vault }: { vault: VaultSummary }) {
  const { t } = useLingui();
  const [open, setOpen] = useState(false);
  if (vault.role === "viewer") return null;
  return (
    <Dialog open={open} onOpenChange={setOpen}>
      <DialogTrigger
        render={
          <IconButton variant="ghost" size="icon-sm" label={t`Snapshot shares for ${vault.name}`} />
        }
      >
        <LinkIcon />
      </DialogTrigger>
      <DialogContent className="max-h-[calc(100dvh-2rem)] overflow-y-auto">
        <DialogHeader>
          <DialogTitle>
            <Trans>Snapshot shares</Trans>
          </DialogTitle>
          <DialogDescription>
            <Trans>
              Send a copy of selected items or save a received snapshot to {vault.name}.
            </Trans>
          </DialogDescription>
        </DialogHeader>
        {open && <SnapshotTabs vault={vault} />}
      </DialogContent>
    </Dialog>
  );
}

function SnapshotTabs({ vault }: { vault: VaultSummary }) {
  const transport = useSharingTransport(vault.id);
  const mayIssue = vault.role === "owner" && !!transport.data?.server;
  return (
    <Tabs defaultValue="receive">
      <TabsList>
        <TabsTrigger value="receive">
          <Trans>Receive</Trans>
        </TabsTrigger>
        {vault.role === "owner" && (
          <TabsTrigger value="manage">
            <Trans>Send and manage</Trans>
          </TabsTrigger>
        )}
      </TabsList>
      <TabsContent value="receive">
        <SnapshotReceiveForm vault={vault.id} />
      </TabsContent>
      <TabsContent value="manage" className="space-y-5">
        {mayIssue ? (
          <>
            <SnapshotIssueForm vault={vault.id} />
            <SnapshotList vault={vault.id} />
          </>
        ) : (
          <p className="text-muted-foreground">
            <Trans>Attach this vault to a sync server to send and manage snapshots.</Trans>
          </p>
        )}
      </TabsContent>
    </Tabs>
  );
}
