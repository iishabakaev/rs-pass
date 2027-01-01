import { Trans, useLingui } from "@lingui/react/macro";
import type { ReactNode } from "react";
import { ErrorText } from "@/components/ErrorText";
import { OptionSelect } from "@/components/OptionSelect";
import { Section } from "@/components/Section";
import type { Settings } from "@/lib/backend";
import { isMobilePlatform, usePlatform } from "@/lib/platform";
import { URL_RULE_LABELS, URL_RULES } from "@/lib/url-rules";
import { useSettings, useUpdateSettings } from "../api/settings";
import { SettingRow } from "./SettingRow";

const AUTO_LOCK_MINUTES = [1, 5, 15, 30, 60, 0];
const CLIPBOARD_SECONDS = [10, 30, 60, 90, 0];
/** `Settings::BACKGROUND_LOCK_NEVER` (`u32::MAX`): no lock for time in the background. */
const BACKGROUND_NEVER = 4_294_967_295;
const BACKGROUND_SECONDS = [0, 30, 120, 300, 900, BACKGROUND_NEVER];

/** `children`: rows from other features (biometric unlock), composed in the route. */
export function SecuritySettings({ children }: { children?: ReactNode }) {
  const { t, i18n } = useLingui();
  const { data: settings, error } = useSettings();
  const update = useUpdateSettings();
  const never = t`Never`;
  const mobile = isMobilePlatform(usePlatform());
  const save = (patch: Partial<Settings>) => settings && update.mutate({ ...settings, ...patch });

  return (
    <Section title={<Trans>Security</Trans>}>
      <ErrorText error={error ?? update.error} />
      <SettingRow id="auto-lock" label={t`Lock after inactivity`}>
        <OptionSelect
          labelledBy="auto-lock"
          value={settings?.auto_lock_minutes}
          options={AUTO_LOCK_MINUTES.map((m) => ({ value: m, label: m ? t`${m} min` : never }))}
          onChange={(auto_lock_minutes) => save({ auto_lock_minutes })}
        />
      </SettingRow>
      {mobile && (
        <BackgroundLockRow
          value={settings?.background_lock_seconds}
          onChange={(background_lock_seconds) => save({ background_lock_seconds })}
        />
      )}
      <SettingRow
        id="default-url-rule"
        label={t`Match new websites by`}
        description={t`For websites added to logins on this device; each website can have its own.`}
      >
        <OptionSelect
          labelledBy="default-url-rule"
          value={settings?.default_url_rule}
          options={URL_RULES.map((value) => ({ value, label: i18n._(URL_RULE_LABELS[value]) }))}
          onChange={(default_url_rule) => save({ default_url_rule })}
        />
      </SettingRow>
      <ClipboardClearRow
        value={settings?.clipboard_clear_seconds}
        onChange={(clipboard_clear_seconds) => save({ clipboard_clear_seconds })}
      />
      {children}
    </Section>
  );
}

interface SecondsRowProps {
  value: number | undefined;
  onChange: (seconds: number) => void;
}

function BackgroundLockRow({ value, onChange }: SecondsRowProps) {
  const { t } = useLingui();
  const span = (s: number) => {
    const m = s / 60;
    return s < 60 ? t`${s} s` : t`${m} min`;
  };
  return (
    <SettingRow
      id="background-lock"
      label={t`Lock in the background after`}
      description={t`Leaving the app: home screen, another app, a file picker.`}
    >
      <OptionSelect
        labelledBy="background-lock"
        value={value}
        options={BACKGROUND_SECONDS.map((s) => ({
          value: s,
          label: s === BACKGROUND_NEVER ? t`Never` : s ? span(s) : t`Immediately`,
        }))}
        onChange={onChange}
      />
    </SettingRow>
  );
}

function ClipboardClearRow({ value, onChange }: SecondsRowProps) {
  const { t } = useLingui();
  const never = t`Never`;
  return (
    <SettingRow
      id="clipboard"
      label={t`Clear clipboard after`}
      description={t`Copied secrets are removed from the clipboard.`}
    >
      <OptionSelect
        labelledBy="clipboard"
        value={value}
        options={CLIPBOARD_SECONDS.map((s) => ({ value: s, label: s ? t`${s} s` : never }))}
        onChange={onChange}
      />
    </SettingRow>
  );
}
