import { Trans } from "@lingui/react/macro";
import { DownloadIcon } from "lucide-react";
import type { ReactNode } from "react";
import { Section } from "@/components/Section";
import { SectionContent } from "@/components/SectionContent";
import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogHeader,
  DialogTitle,
  DialogTrigger,
} from "@/components/ui/dialog";
import { AddDeviceDialog } from "./AddDeviceDialog";

/** Settings → Sync: give your vaults to another own device, or get them from one. `getVaults`:
 * the join form, composed by the route (its commands belong to sharing). */
export function OtherDevicesSection({ getVaults }: { getVaults?: ReactNode }) {
  return (
    <Section
      title={<Trans>Your other devices</Trans>}
      description={
        <Trans>
          Each of your devices keeps every vault it syncs. Vaults shared with other people are
          managed in Settings → Vaults.
        </Trans>
      }
    >
      <SectionContent>
        <div className="flex flex-wrap gap-2">
          <AddDeviceDialog />
          {getVaults && <GetVaultsDialog>{getVaults}</GetVaultsDialog>}
        </div>
      </SectionContent>
    </Section>
  );
}

function GetVaultsDialog({ children }: { children: ReactNode }) {
  return (
    <Dialog>
      <DialogTrigger render={<Button variant="outline" />}>
        <DownloadIcon />
        <Trans>Get vaults from another device…</Trans>
      </DialogTrigger>
      <DialogContent className="max-h-[calc(100dvh-2rem)] min-w-0 overflow-x-hidden overflow-y-auto sm:max-w-md">
        <DialogHeader>
          <DialogTitle>
            <Trans>Get vaults from another device</Trans>
          </DialogTitle>
          <DialogDescription>
            <Trans>
              Vaults of yours that another of your devices has and this one does not: open them from
              the folder or server they sync through, or pair directly. On that device, Settings →
              Sync → “Add a device…” shows what to enter.
            </Trans>
          </DialogDescription>
        </DialogHeader>
        {children}
      </DialogContent>
    </Dialog>
  );
}
