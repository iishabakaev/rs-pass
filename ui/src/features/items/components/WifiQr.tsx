import { Trans, useLingui } from "@lingui/react/macro";
import { QrCodeIcon } from "lucide-react";
import { Button } from "@/components/ui/button";
import { backend } from "@/lib/backend";
import { toastError } from "@/lib/backend-errors";
import { useTimedReveal } from "../hooks/useReveal";

const loadQr = (id: string) => backend.itemWifiQr(id);

export function WifiQr({ id }: { id: string }) {
  const { t } = useLingui();
  const { value, pending, toggle } = useTimedReveal(id, loadQr);
  return (
    <div className="grid justify-items-start gap-2">
      <Button
        variant="outline"
        aria-expanded={value !== null}
        disabled={pending}
        onClick={() => toggle().catch(toastError)}
      >
        <QrCodeIcon />
        {value ? <Trans>Hide join QR</Trans> : <Trans>Show join QR</Trans>}
      </Button>
      {value && (
        <img src={value} width={320} height={320} className="max-w-full" alt={t`Wi-Fi join QR`} />
      )}
    </div>
  );
}
