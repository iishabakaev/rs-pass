import { useNavigate } from "@tanstack/react-router";
import { useEffect } from "react";
import { backend } from "@/lib/backend";
import { isMobilePlatform, usePlatform } from "@/lib/platform";

export function WidgetGeneratorEvents() {
  const mobile = isMobilePlatform(usePlatform());
  const navigate = useNavigate();

  useEffect(() => {
    if (!mobile) return;

    let active = true;
    const openPending = async () => {
      if (active && (await backend.generatorWidgetTake())) {
        await navigate({ to: "/generator" });
      }
    };
    const listener = backend.onGeneratorWidgetRequested(() => {
      void openPending().catch(() => {});
    });
    void listener.then(openPending).catch(() => {});
    return () => {
      active = false;
      void listener.then((off) => off()).catch(() => {});
    };
  }, [mobile, navigate]);

  return null;
}
