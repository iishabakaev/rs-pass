import { useEffect, useEffectEvent, useRef } from "react";
import { useSecretAction } from "./secret-action";

/** The native scanner belongs to the form that opened it. Discard late results on unmount. */
export function useCameraQr<A extends unknown[], R>(
  scan: (scanId: number, ...args: A) => Promise<R>,
  cancel: (scanId: number) => Promise<unknown>,
) {
  const active = useRef<number | null>(null);
  const { run, pending, error } = useSecretAction(scan);
  const onClose = useEffectEvent(() => {
    const id = active.current;
    active.current = null;
    if (id !== null) void cancel(id).catch(() => undefined);
  });
  useEffect(() => () => onClose(), []);
  async function start(...args: A) {
    if (active.current !== null) return;
    const id = crypto.getRandomValues(new Uint32Array(1))[0] ?? 0;
    active.current = id;
    const result = await run(id, ...args);
    if (active.current !== id) return;
    active.current = null;
    return result;
  }
  return { start, pending, error };
}
