import { useEffect, useState } from "react";

const secondsUntil = (until: string | undefined): number =>
  until ? Math.max(0, Math.round((Date.parse(until) - Date.now()) / 1000)) : 0;

/** Seconds left until `until` (ISO), updated every second; 0 once past. */
export function useCountdown(until: string | undefined): number {
  const [seconds, setSeconds] = useState(() => secondsUntil(until));
  useEffect(() => {
    setSeconds(secondsUntil(until));
    const timer = setInterval(() => setSeconds(secondsUntil(until)), 1000);
    return () => clearInterval(timer);
  }, [until]);
  return seconds;
}
