import { useLingui } from "@lingui/react/macro";
import { CameraIcon, ScanQrCodeIcon } from "lucide-react";
import { useEffect, useRef } from "react";
import { toast } from "sonner";
import { IconButton } from "@/components/IconButton";
import { backend } from "@/lib/backend";
import { toastError } from "@/lib/backend-errors";
import { useCameraQr } from "@/lib/camera-qr";
import { isMobilePlatform, usePlatform } from "@/lib/platform";
import { useSecretAction } from "@/lib/secret-action";

export function ScanQrButton({ onValue }: { onValue: (uri: string) => void }) {
  const { t } = useLingui();
  const mobile = isMobilePlatform(usePlatform());
  const image = useSecretAction(backend.totpScanQrImage);
  const camera = useCameraQr(backend.totpScanQrCamera, backend.totpCancelQrCamera);
  const mounted = useRef(false);
  useEffect(() => {
    mounted.current = true;
    return () => {
      mounted.current = false;
    };
  }, []);
  async function scanImage() {
    const result = await image.run();
    if (!mounted.current) return;
    if (!result.ok) toastError(result.error);
    else if (result.value) onValue(result.value);
  }
  async function scanCamera() {
    const result = await camera.start();
    if (!result) return;
    if (!result.ok) {
      toastError(result.error);
      return;
    }
    switch (result.value.status) {
      case "setup":
        onValue(result.value.uri);
        break;
      case "invalid":
        toast.error(t`This QR code does not contain a one-time password setup.`);
        break;
      case "unavailable":
        toast.error(t`Camera unavailable. Paste the setup key or choose a QR image.`);
        break;
    }
  }
  const busy = image.pending || camera.pending;
  return (
    <>
      {mobile && (
        <IconButton
          type="button"
          variant="outline"
          label={t`Scan QR code with camera`}
          disabled={busy}
          onClick={scanCamera}
        >
          <CameraIcon />
        </IconButton>
      )}
      <IconButton
        type="button"
        variant="outline"
        label={t`Scan QR code from image`}
        disabled={busy}
        onClick={scanImage}
      >
        <ScanQrCodeIcon />
      </IconButton>
    </>
  );
}
