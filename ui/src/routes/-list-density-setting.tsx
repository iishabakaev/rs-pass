import { useLingui } from "@lingui/react/macro";
import { OptionSelect } from "@/components/OptionSelect";
import { type ListDensity, useListPrefs } from "@/features/items/stores/list-prefs";
import { SettingRow } from "@/features/settings/components/SettingRow";

/** Settings → Appearance (desktop): item list rows; phones keep 44 pt rows. */
export function ListDensitySetting() {
  const { t } = useLingui();
  const density = useListPrefs((s) => s.density);
  const set = useListPrefs((s) => s.set);
  return (
    <SettingRow id="list-density" label={t`Item list`}>
      <OptionSelect<ListDensity>
        labelledBy="list-density"
        value={density}
        options={[
          { value: "comfortable", label: t`Comfortable` },
          { value: "compact", label: t`Compact` },
        ]}
        onChange={(value) => set({ density: value })}
      />
    </SettingRow>
  );
}
