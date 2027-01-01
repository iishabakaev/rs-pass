import { useCallback, useLayoutEffect, useRef } from "react";
import { backend } from "@/lib/backend";
import { toastError } from "@/lib/backend-errors";

type Defaults = Parameters<typeof backend.generatorSetDefaults>[0];
const SAVE_DELAY_MS = 500;

// Keep writes ordered even if the dialog closes and reopens during a desktop save.
let saving = Promise.resolve();

export function useGeneratorDefaults(options: Defaults) {
  const valid = useRef<Defaults | null>(null);
  const sent = useRef<Defaults | null>(null);
  const timer = useRef<ReturnType<typeof setTimeout> | null>(null);

  const flush = useCallback(() => {
    if (timer.current !== null) clearTimeout(timer.current);
    timer.current = null;
    if (valid.current && valid.current !== sent.current) {
      sent.current = valid.current;
      const { mode, password, passphrase } = valid.current;
      saving = saving
        .then(async () => {
          await backend.generatorSetDefaults({ mode, password, passphrase });
        })
        .catch(toastError);
    }
    return saving;
  }, []);

  // Slider steps reset the deadline. Only a successful generation can replace valid choices.
  useLayoutEffect(() => {
    timer.current = setTimeout(flush, SAVE_DELAY_MS);
    return () => {
      if (timer.current !== null) clearTimeout(timer.current);
    };
  }, [options, flush]);
  useLayoutEffect(() => () => void flush(), [flush]);

  const validated = useCallback(() => {
    valid.current = options;
    if (timer.current === null) void flush();
  }, [options, flush]);

  return { validated, flush };
}
