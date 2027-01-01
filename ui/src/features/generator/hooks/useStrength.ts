import { useEffect, useState } from "react";
import { backend, type Strength } from "@/lib/backend";

const DEBOUNCE_MS = 150;

/** Debounced strength estimate; result kept locally, never in the query cache (key would hold the password). */
export function useStrength(password: string | (() => string)): Strength | null {
  const [strength, setStrength] = useState<Strength | null>(null);
  useEffect(() => {
    if (!password) {
      setStrength(null);
      return;
    }
    let live = true;
    const timer = setTimeout(() => {
      const value = typeof password === "string" ? password : password();
      if (!value) return;
      backend.generatorStrength(value).then(
        (s) => live && setStrength(s),
        () => live && setStrength(null),
      );
    }, DEBOUNCE_MS);
    return () => {
      live = false;
      clearTimeout(timer);
    };
  }, [password]);
  return strength;
}
