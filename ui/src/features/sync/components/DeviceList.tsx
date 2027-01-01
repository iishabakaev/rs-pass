import { Trans, useLingui } from "@lingui/react/macro";
import { LaptopIcon } from "lucide-react";
import { Section } from "@/components/Section";
import { Badge } from "@/components/ui/badge";
import type { SyncDevice } from "@/lib/backend";
import { useSyncDevices } from "../api/sync";
import { RevokeDeviceButton } from "./RevokeDeviceButton";

interface DeviceListProps {
  vault: string;
  /** Not in shared vaults: their list also holds other members' devices (remove the member). */
  revocable: boolean;
}

/** Devices that have this vault: this one, your other devices, revoked ones. */
export function DeviceList({ vault, revocable }: DeviceListProps) {
  const { data: devices = [] } = useSyncDevices(vault, true);
  return (
    <Section title={<Trans>Devices</Trans>} level={3} as="ul">
      {devices.map((d) => (
        <DeviceRow key={d.id} vault={vault} device={d} revocable={revocable} />
      ))}
    </Section>
  );
}

function DeviceRow({ vault, device: d, revocable }: { device: SyncDevice } & DeviceListProps) {
  const { i18n } = useLingui();
  const name = d.name ?? d.id.slice(0, 8);
  const seen = d.last_seen
    ? i18n.date(d.last_seen, { dateStyle: "medium", timeStyle: "short" })
    : null;
  return (
    <li className="flex items-center gap-3 px-3 py-2 text-sm">
      <LaptopIcon aria-hidden className="size-4 text-muted-foreground" />
      <span className="min-w-0 flex-1">
        <span className="block truncate font-medium">
          {name} {d.platform && <span className="text-muted-foreground">· {d.platform}</span>}
        </span>
        <span className="block text-xs text-muted-foreground">
          {seen ? <Trans>Last change {seen}</Trans> : <Trans>No changes from it yet</Trans>}
        </span>
      </span>
      {d.current && (
        <Badge variant="secondary">
          <Trans>This device</Trans>
        </Badge>
      )}
      {d.revoked && (
        <Badge variant="outline">
          <Trans>Revoked</Trans>
        </Badge>
      )}
      {revocable && !d.current && !d.revoked && (
        <RevokeDeviceButton vault={vault} device={d.id} name={name} />
      )}
    </li>
  );
}
