import { Trans, useLingui } from "@lingui/react/macro";
import { CopyIcon, SmartphoneIcon } from "lucide-react";
import { IconButton } from "@/components/IconButton";
import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogHeader,
  DialogTitle,
  DialogTrigger,
} from "@/components/ui/dialog";
import { useClipboard } from "@/lib/clipboard";
import {
  type DirectVault,
  type FolderSource,
  type ServerSource,
  useAddDeviceSources,
} from "../hooks/useAddDeviceSources";
import { PairDeviceDialog } from "./PairDeviceDialog";

/** Another own device gets every vault from where it syncs: folder, server or Direct pairing. Vaults that sync nowhere are named, so none is silently missing. */
export function AddDeviceDialog() {
  const { folders, servers, direct, nowhere } = useAddDeviceSources();
  const names = nowhere.map((v) => v.name).join(", ");
  return (
    <Dialog>
      <DialogTrigger render={<Button variant="outline" />}>
        <SmartphoneIcon />
        <Trans>Add a device…</Trans>
      </DialogTrigger>
      <DialogContent className="max-h-[calc(100dvh-2rem)] min-w-0 overflow-x-hidden overflow-y-auto sm:max-w-md">
        <DialogHeader>
          <DialogTitle>
            <Trans>Add a device</Trans>
          </DialogTitle>
          <DialogDescription>
            <Trans>
              On your other device choose “Join existing vault” and have your master password and
              Secret Key ready. It gets your vaults from where they sync:
            </Trans>
          </DialogDescription>
        </DialogHeader>
        {folders.map((f) => (
          <FolderBlock key={f.path} source={f} />
        ))}
        {servers.map((s) => (
          <ServerBlock key={s.vaults[0]?.id} source={s} />
        ))}
        {direct.length > 0 && <DirectBlock vaults={direct} />}
        {nowhere.length > 0 && (
          <p className="text-sm text-muted-foreground">
            <Trans>
              Not syncing, so another device cannot get them yet: {names}. Set up their sync here
              first.
            </Trans>
          </p>
        )}
      </DialogContent>
    </Dialog>
  );
}

function DirectBlock({ vaults }: { vaults: DirectVault[] }) {
  const { t } = useLingui();
  const own = vaults.filter((v) => v.canPairDevice);
  return (
    <section className="flex flex-col gap-2 text-sm">
      <h3 className="font-medium">
        <Trans>Direct</Trans>
      </h3>
      <p className="text-muted-foreground">
        <Trans>Keep this device unlocked while pairing.</Trans>
      </p>
      {own[0] && own.length > 1 && (
        <PairDeviceDialog
          vault={own[0].id}
          name={own.map((v) => v.name).join(", ")}
          intent="account"
        />
      )}
      <ul aria-label={t`Vaults that sync directly`} className="flex flex-col gap-2">
        {vaults.map((v) => (
          <li key={v.id} className="flex items-center gap-2">
            <span className="min-w-0 flex-1 truncate">{v.name}</span>
            {v.canPairDevice ? (
              <PairDeviceDialog vault={v.id} name={v.name} />
            ) : (
              <span className="text-muted-foreground">
                <Trans>Unavailable for own-device pairing</Trans>
              </span>
            )}
          </li>
        ))}
      </ul>
    </section>
  );
}

function FolderBlock({ source }: { source: FolderSource }) {
  const names = source.vaults.map((v) => v.name).join(", ");
  return (
    <section className="flex flex-col gap-1 text-sm">
      <h3 className="font-medium">
        <Trans>Folder</Trans>
      </h3>
      <p className="font-mono text-xs break-all text-muted-foreground">{source.path}</p>
      <p>
        <Trans>
          Make this folder available there with the same app (iCloud Drive, Syncthing, Dropbox),
          then choose it under Folder or iCloud: {names} and every other vault of yours in it join
          at once.
        </Trans>
      </p>
    </section>
  );
}

function ServerBlock({ source }: { source: ServerSource }) {
  const { t } = useLingui();
  const { copyValue } = useClipboard();
  const ids = source.vaults.map((v) => v.id).join("\n");
  const hidden = source.url.endsWith("/…");
  return (
    <section className="flex flex-col gap-1 text-sm">
      <h3 className="font-medium">
        <Trans>Server</Trans>
      </h3>
      <p className="flex items-center gap-1">
        <span className="min-w-0 flex-1 font-mono text-xs break-all">{source.url}</span>
        {!hidden && (
          <IconButton
            variant="ghost"
            size="icon"
            label={t`Copy server address ${source.url}`}
            onClick={() => copyValue(source.url)}
          >
            <CopyIcon />
          </IconButton>
        )}
      </p>
      <ul className="flex flex-col gap-0.5">
        {source.vaults.map((v) => (
          <li key={v.id} className="text-xs">
            {v.name}: <span className="font-mono break-all">{v.id}</span>
          </li>
        ))}
      </ul>
      <Button
        variant="outline"
        size="sm"
        className="self-start"
        onClick={() => copyValue(ids)}
        aria-label={t`Copy vault IDs for ${source.url}`}
      >
        <CopyIcon />
        <Trans>Copy vault IDs</Trans>
      </Button>
      <p className="text-muted-foreground">
        {hidden ? (
          <Trans>
            Enter the full address from your provider and the vault ID. The server path is hidden
            here.
          </Trans>
        ) : source.vaults.length > 1 ? (
          <Trans>
            Enter the address and one vault ID under Server. The others at once, one per line:
            Settings → Sync → “Get vaults from another device…” → Server on that device.
          </Trans>
        ) : (
          <Trans>Enter the address and the vault ID under Server.</Trans>
        )}
      </p>
    </section>
  );
}
