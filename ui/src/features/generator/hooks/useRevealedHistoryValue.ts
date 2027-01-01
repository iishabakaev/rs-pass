import { useCallback, useEffect, useLayoutEffect, useRef, useState } from "react";
import { backend } from "@/lib/backend";
import { useHistoryError } from "../api/history";

const REVEAL_MS = 30_000;

/** Invalidate a reveal on every list change, even if the selected id survives. */
export function useRevealedHistoryValue(entries: readonly unknown[] | undefined) {
  const onError = useHistoryError();
  const [shownId, setShownId] = useState<string | null>(null);
  const value = useRef("");
  const generation = useRef(0);
  const hide = useCallback(() => {
    generation.current++;
    value.current = "";
    setShownId(null);
  }, []);

  useLayoutEffect(() => {
    hide();
    const onVisibility = () => document.hidden && hide();
    window.addEventListener("blur", hide);
    document.addEventListener("visibilitychange", onVisibility);
    return () => {
      generation.current++;
      value.current = "";
      window.removeEventListener("blur", hide);
      document.removeEventListener("visibilitychange", onVisibility);
    };
  }, [entries, hide]);

  useEffect(() => {
    if (shownId === null) return;
    const timer = setTimeout(hide, REVEAL_MS);
    return () => clearTimeout(timer);
  }, [shownId, hide]);

  const reveal = async (id: string) => {
    if (!entries) return;
    hide();
    const request = generation.current;
    try {
      const result = await backend.generatorHistoryReveal(id);
      if (request !== generation.current || document.hidden) return;
      value.current = result;
      setShownId(id);
    } catch (error) {
      if (request === generation.current) onError(error);
    }
  };

  const showValue = useCallback((node: HTMLSpanElement | null) => {
    if (node) node.textContent = value.current;
  }, []);

  const copy = (id: string) => {
    if (entries) void backend.generatorHistoryCopy(id).catch(onError);
  };
  return { reveal, copy, hide, shownId, showValue };
}
