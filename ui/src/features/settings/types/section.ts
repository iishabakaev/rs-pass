import type { ReactNode } from "react";
import { z } from "zod";

/** In list order; each platform shows a subset (desktop.md § Settings, mobile.md § Layout). */
export const SETTINGS_SECTIONS = [
  "security",
  "appearance",
  "autofill",
  "account",
  "vaults",
  "sync",
  "extension",
  "ssh",
  "agents",
  "secrets",
  "about",
] as const;

export type SettingsSectionId = (typeof SETTINGS_SECTIONS)[number];

/** `/settings?section=sync`: the open section; none = first (two columns) or the list (narrow). */
export const settingsSearchSchema = z.object({
  section: z.enum(SETTINGS_SECTIONS).optional().catch(undefined),
});

export interface SettingsSection {
  id: SettingsSectionId;
  label: string;
  content: ReactNode;
}
