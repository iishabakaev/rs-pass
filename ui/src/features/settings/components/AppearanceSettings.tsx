import { Trans, useLingui } from "@lingui/react/macro";
import type { ReactNode } from "react";
import { OptionSelect } from "@/components/OptionSelect";
import { Section } from "@/components/Section";
import { useTheme } from "@/features/settings/stores/theme";
import { activateLocale, LOCALES, type Locale } from "@/lib/i18n";
import { SettingRow } from "./SettingRow";

const LOCALE_OPTIONS = Object.entries(LOCALES).map(([value, label]) => ({
  value: value as Locale,
  label,
}));

/** `children`: rows that exist only on some platforms (website icons), composed in the route. */
export function AppearanceSettings({ children }: { children?: ReactNode }) {
  const { t, i18n } = useLingui();
  const { theme, setTheme } = useTheme();
  return (
    <Section title={<Trans>Appearance</Trans>}>
      <SettingRow id="theme" label={t`Theme`}>
        <OptionSelect
          labelledBy="theme"
          value={theme}
          options={[
            { value: "system", label: t`System` },
            { value: "light", label: t`Light` },
            { value: "dark", label: t`Dark` },
          ]}
          onChange={setTheme}
        />
      </SettingRow>
      <SettingRow id="language" label={t`Language`}>
        <OptionSelect
          labelledBy="language"
          value={i18n.locale as Locale}
          options={LOCALE_OPTIONS}
          onChange={(locale) => void activateLocale(locale)}
        />
      </SettingRow>
      {children}
    </Section>
  );
}
