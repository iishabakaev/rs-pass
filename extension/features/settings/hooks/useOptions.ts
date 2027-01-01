import { useEffect, useState } from "react";
import { browser } from "wxt/browser";
import { FILL_COMMAND } from "@/lib/commands";
import { DEFAULT_SETTINGS, loadSettings, type Settings, saveSettings } from "../settings";

/** Extension options and the shortcut the browser has bound to "Fill login" ("" = none). */
export function useOptions() {
  const [settings, setSettings] = useState<Settings>(DEFAULT_SETTINGS);
  const [shortcut, setShortcut] = useState<string | null>(null);

  useEffect(() => {
    void loadSettings().then(setSettings);
    void browser.commands
      ?.getAll()
      .then((all) => setShortcut(all.find((c) => c.name === FILL_COMMAND)?.shortcut ?? ""));
  }, []);

  const update = (patch: Partial<Settings>) => {
    setSettings((s) => ({ ...s, ...patch }));
    void saveSettings(patch);
  };
  return { settings, update, shortcut };
}
