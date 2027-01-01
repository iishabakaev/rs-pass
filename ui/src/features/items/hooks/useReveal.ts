import { useQueryClient } from "@tanstack/react-query";
import { useCallback, useEffect, useRef, useState } from "react";
import { backend, type FieldRef } from "@/lib/backend";
import { markUsed } from "@/lib/last-used";

export const REVEAL_MS = 30_000;

/** Ignore outstanding reads after blur, lock/unmount, or a switch to another item. */
export function useTimedReveal(id: string, read: (id: string) => Promise<string>) {
  const client = useQueryClient();
  const [value, setValue] = useState<string | null>(null);
  const [pending, setPending] = useState(false);
  const generation = useRef(0);
  const hide = useCallback(() => {
    generation.current++;
    setValue(null);
    setPending(false);
  }, []);

  useEffect(() => {
    hide();
    const onVisibility = () => document.hidden && hide();
    window.addEventListener("blur", hide);
    document.addEventListener("visibilitychange", onVisibility);
    return () => {
      generation.current++;
      window.removeEventListener("blur", hide);
      document.removeEventListener("visibilitychange", onVisibility);
    };
  }, [id, read, hide]);

  useEffect(() => {
    if (value === null) return;
    const timer = setTimeout(hide, REVEAL_MS);
    return () => clearTimeout(timer);
  }, [value, hide]);

  const reveal = async () => {
    const request = ++generation.current;
    setPending(true);
    try {
      const result = await read(id);
      if (request === generation.current && !document.hidden) {
        setValue(result);
        markUsed(client, id);
      }
    } finally {
      if (request === generation.current) setPending(false);
    }
  };
  const toggle = async () => (value === null ? reveal() : hide());

  return { value, pending, reveal, hide, toggle };
}

export function useReveal(id: string, field: FieldRef) {
  const read = useCallback((item: string) => backend.itemReveal(item, field), [field]);
  return useTimedReveal(id, read);
}
