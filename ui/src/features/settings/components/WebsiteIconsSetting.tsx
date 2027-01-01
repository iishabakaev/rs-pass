import { useLingui } from "@lingui/react/macro";
import { useQueryClient } from "@tanstack/react-query";
import { Switch } from "@/components/ui/switch";
import { useSettings, useUpdateSettings } from "../api/settings";
import { SettingRow } from "./SettingRow";

/** Opt-in: the desktop asks each login's own site for its icon (no third-party service). */
export function WebsiteIconsSetting() {
  const { t } = useLingui();
  const client = useQueryClient();
  const { data: settings } = useSettings();
  const update = useUpdateSettings();
  return (
    <SettingRow
      id="website-icons"
      label={t`Website icons`}
      description={t`Shows each login's site icon, fetched by rs-pass directly from that site. The sites learn your IP address and that you use rs-pass for them. Off by default.`}
    >
      <Switch
        aria-labelledby="website-icons"
        checked={settings?.favicons_enabled ?? false}
        disabled={!settings}
        onCheckedChange={(on) => {
          if (!settings) return;
          update.mutate(
            { ...settings, favicons_enabled: on },
            { onSettled: () => client.resetQueries({ queryKey: ["item-icon"] }) },
          );
        }}
      />
    </SettingRow>
  );
}
