import { useState } from "react";
import { backend } from "@/lib/backend";
import { useCameraQr } from "@/lib/camera-qr";
import type { JoinDirectMode } from "./useJoinDirectFlow";

export function usePairingQrScan(mode: JoinDirectMode, setOffer: (offer: string) => void) {
  const [problem, setProblem] = useState<"unavailable" | "invalid" | null>(null);
  const { start, pending, error } = useCameraQr(backend.p2pScanOffer, backend.p2pScanCancel);
  const scanOffer = async () => {
    setProblem(null);
    const result = await start(mode !== "device");
    if (!result?.ok) return;
    const { value } = result;
    if (value.status === "offer") setOffer(value.text);
    if (value.status === "unavailable" || value.status === "invalid") setProblem(value.status);
  };
  return { scanOffer, pending, problem, error };
}
