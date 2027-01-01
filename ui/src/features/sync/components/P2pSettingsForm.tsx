import { Trans, useLingui } from "@lingui/react/macro";
import { RadioTowerIcon } from "lucide-react";
import { useId, useState } from "react";
import { OptionSelect } from "@/components/OptionSelect";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Switch } from "@/components/ui/switch";
import type { P2pStatus } from "@/lib/backend";
import { type P2pChoice, useP2pDiscoverySupported } from "../api/p2p";

type RelayMode = "none" | "n0" | "own";

const modeOf = (relay: string | null | undefined): RelayMode =>
  !relay ? "none" : relay === "n0" ? "n0" : "own";

interface P2pSettingsFormProps {
  /** Settings of a vault that already syncs directly (change them). */
  current?: P2pStatus;
  /** No vault picked. */
  disabled?: boolean;
  pending: boolean;
  /** Errors are shown by the caller. */
  onSubmit: (choice: P2pChoice) => void;
}

/** Direct sync between a vault's devices; relay and local discovery are opt-in. */
export function P2pSettingsForm({
  current,
  disabled = false,
  pending,
  onSubmit,
}: P2pSettingsFormProps) {
  const relayLabel = useId();
  const [mode, setMode] = useState<RelayMode>(modeOf(current?.relay));
  const [url, setUrl] = useState(mode === "own" ? (current?.relay ?? "") : "");
  const discovery = useP2pDiscoverySupported();
  const [mdns, setMdns] = useState(current?.mdns ?? false);
  const relay = mode === "none" ? null : mode === "n0" ? "n0" : url.trim();

  return (
    <form
      className="flex flex-col gap-3"
      onSubmit={(e) => {
        e.preventDefault();
        onSubmit({ relay, mdns: discovery && mdns });
      }}
    >
      <p className="text-sm text-muted-foreground">
        <Trans>
          Devices of a vault sync with each other directly, end-to-end encrypted. At least one other
          device must be online at the same time.
        </Trans>
      </p>
      <RelayField labelId={relayLabel} mode={mode} onMode={setMode} url={url} onUrl={setUrl} />
      {discovery && (
        <>
          <Label className="flex items-center gap-2 font-normal">
            <Switch checked={mdns} onCheckedChange={setMdns} />
            <Trans>Find devices on the local network</Trans>
          </Label>
          <p className="-mt-2 text-xs text-muted-foreground">
            <Trans>
              Announces this device on the local network (mDNS), visible to others there.
            </Trans>
          </p>
        </>
      )}
      <Button
        type="submit"
        className="self-start"
        disabled={disabled || pending || (mode === "own" && !url.trim())}
      >
        <RadioTowerIcon />
        {current ? <Trans>Save direct sync settings</Trans> : <Trans>Use direct sync</Trans>}
      </Button>
    </form>
  );
}

interface RelayFieldProps {
  labelId: string;
  mode: RelayMode;
  onMode: (mode: RelayMode) => void;
  url: string;
  onUrl: (url: string) => void;
}

function RelayField({ labelId, mode, onMode, url, onUrl }: RelayFieldProps) {
  const { t } = useLingui();
  return (
    <div className="flex flex-col gap-2">
      <Label id={labelId}>{t`Relay`}</Label>
      <OptionSelect
        labelledBy={labelId}
        value={mode}
        options={[
          { value: "none", label: t`None (same network or reachable address)` },
          { value: "n0", label: t`Public relays by n0` },
          { value: "own", label: t`Own relay server` },
        ]}
        onChange={onMode}
      />
      {mode === "own" && (
        <Input
          aria-label={t`Relay server address`}
          type="url"
          placeholder="https://relay.example.org"
          value={url}
          onChange={(e) => onUrl(e.target.value)}
        />
      )}
      <p className="text-xs text-muted-foreground">
        <Trans>
          A relay helps devices on different networks find each other. It cannot read your vault but
          sees your devices' IP addresses and when they connect. The public relays are run by n0,
          the developers of iroh.
        </Trans>
      </p>
    </div>
  );
}
