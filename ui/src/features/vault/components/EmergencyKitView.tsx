import { Trans, useLingui } from "@lingui/react/macro";
import { CopyIcon, PrinterIcon } from "lucide-react";
import { useState } from "react";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardFooter } from "@/components/ui/card";
import { Checkbox } from "@/components/ui/checkbox";
import { Label } from "@/components/ui/label";
import type { EmergencyKit } from "@/lib/backend";
import { useClipboard } from "@/lib/clipboard";
import { VaultCardHeader } from "./VaultCardHeader";

interface EmergencyKitViewProps {
  kit: EmergencyKit;
  onDone: () => void;
}

export function EmergencyKitView({ kit, onDone }: EmergencyKitViewProps) {
  const [saved, setSaved] = useState(false);
  const { copyValue } = useClipboard();
  return (
    <Card className="w-full max-w-lg print:border-0 print:shadow-none">
      <VaultCardHeader
        title={<Trans>Emergency Kit</Trans>}
        description={
          <Trans>
            Print or write down your Secret Key and keep it somewhere safe. You need it with your
            master password to unlock on a new device. Nobody can recover it for you.
          </Trans>
        }
      />
      <CardContent className="flex flex-col gap-4">
        <KitDetails kit={kit} />
        <div className="flex flex-wrap gap-2 print:hidden">
          <Button variant="outline" onClick={() => window.print()}>
            <PrinterIcon />
            <Trans>Print Emergency Kit</Trans>
          </Button>
          <Button variant="outline" onClick={() => void copyValue(kit.secret_key)}>
            <CopyIcon />
            <Trans>Copy Secret Key</Trans>
          </Button>
        </div>
      </CardContent>
      <CardFooter className="flex flex-col items-stretch gap-4 print:hidden">
        <Label className="flex items-center gap-2 font-normal">
          <Checkbox checked={saved} onCheckedChange={setSaved} />
          <Trans>I saved my Secret Key</Trans>
        </Label>
        <Button disabled={!saved} onClick={onDone}>
          <Trans>Continue</Trans>
        </Button>
      </CardFooter>
    </Card>
  );
}

function KitDetails({ kit }: { kit: EmergencyKit }) {
  const { i18n } = useLingui();
  return (
    <dl className="grid gap-3 text-sm">
      <div>
        <dt className="text-muted-foreground">
          <Trans>Secret Key</Trans>
        </dt>
        {/* No forced breaks: lines wrap only after a hyphen, never inside a group. */}
        <dd className="mt-1 rounded-md border bg-muted px-3 py-2 font-mono text-sm tracking-wide wrap-normal break-normal select-all md:text-base">
          {kit.secret_key}
        </dd>
      </div>
      <div>
        <dt className="text-muted-foreground">
          <Trans>Account ID</Trans>
        </dt>
        <dd className="font-mono break-all">{kit.account_id}</dd>
        <dd className="mt-1 text-xs text-muted-foreground">
          <Trans>Identifies your account to a sync server. Not secret.</Trans>
        </dd>
      </div>
      {kit.created && (
        <div>
          <dt className="text-muted-foreground">
            <Trans>Created</Trans>
          </dt>
          <dd>{i18n.date(kit.created, { dateStyle: "long", timeStyle: "short" })}</dd>
        </div>
      )}
    </dl>
  );
}
