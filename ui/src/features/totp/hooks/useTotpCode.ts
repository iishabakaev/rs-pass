import { useEffect, useState } from "react";
import { backend, type TotpCode } from "@/lib/backend";

/** Polls the Rust-computed code; refreshes when the period rolls over. Kept out of the query cache. */
export function useTotpCode(itemId: string) {
  const [code, setCode] = useState<TotpCode | null>(null);
  const [remaining, setRemaining] = useState(0);
  const [error, setError] = useState<unknown>(null);

  useEffect(() => {
    let live = true;
    let timer: ReturnType<typeof setTimeout> | undefined;
    let expires = 0;
    const refresh = async () => {
      try {
        const next = await backend.totpCode(itemId);
        if (!live) return;
        expires = Date.now() + next.remaining * 1000;
        setCode(next);
        setRemaining(next.remaining);
        setError(null);
      } catch (e) {
        if (live) setError(e);
      }
    };
    const tick = async () => {
      const left = Math.ceil((expires - Date.now()) / 1000);
      if (left <= 0) await refresh();
      else setRemaining(left);
      if (live) timer = setTimeout(tick, 1000 - (Date.now() % 1000));
    };
    void tick();
    return () => {
      live = false;
      clearTimeout(timer);
    };
  }, [itemId]);

  return { code: code?.code ?? null, period: code?.period ?? 30, remaining, error };
}
