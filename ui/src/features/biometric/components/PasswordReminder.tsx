import { useLingui } from "@lingui/react/macro";
import { ErrorText } from "@/components/ErrorText";
import { OptionSelect } from "@/components/OptionSelect";
import { useSetPasswordReminder } from "../api/biometric";

const DAYS = [0, 7, 30, 90];

/** Optional memory aid while biometric unlock is on (device-wide). */
export function PasswordReminder({ days }: { days: number }) {
  const { t } = useLingui();
  const update = useSetPasswordReminder();
  return (
    <div className="flex flex-col gap-1 pt-2">
      <div className="flex items-center justify-between gap-6">
        <div className="min-w-0">
          <p id="password-reminder" className="text-sm font-medium">
            {t`Ask for master password periodically`}
          </p>
          <p className="text-xs text-muted-foreground">
            {t`Helps you remember it. Counts from the last time you typed it.`}
          </p>
        </div>
        <div className="flex w-36 shrink-0 justify-end md:w-44">
          <OptionSelect
            labelledBy="password-reminder"
            value={days}
            options={DAYS.map((d) => ({ value: d, label: d ? t`Every ${d} days` : t`Off` }))}
            onChange={(next) => update.mutate(next)}
          />
        </div>
      </div>
      <ErrorText error={update.error} />
    </div>
  );
}
