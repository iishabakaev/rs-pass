import type { MessageDescriptor } from "@lingui/core";
import { Trans, useLingui } from "@lingui/react/macro";
import { cn } from "cn";
import { STRENGTH_LABELS } from "@/lib/strength";
import { useStrength } from "../hooks/useStrength";

const COLORS = [
  "bg-strength-0",
  "bg-strength-1",
  "bg-strength-2",
  "bg-strength-3",
  "bg-strength-4",
];

interface StrengthMeterProps {
  password: string | (() => string);
  /** Exact entropy from generator rules; replaces the zxcvbn estimate, which caps at 64 bits. */
  entropyBits?: number;
}

export function StrengthMeter({ password, entropyBits }: StrengthMeterProps) {
  const { i18n } = useLingui();
  const strength = useStrength(password);
  const score = strength?.score ?? -1;
  const bits = entropyBits ?? strength?.entropy_bits ?? 0;

  return (
    <div className="flex flex-col gap-1" aria-live="polite">
      <div className="grid grid-cols-5 gap-1" aria-hidden>
        {COLORS.map((color, i) => (
          <span
            key={color}
            className={cn("h-1 rounded-full bg-muted", i <= score && COLORS[score])}
          />
        ))}
      </div>
      {/* Line kept while empty so surrounding layout doesn't jump when the label appears. */}
      <p className="min-h-4 text-xs text-muted-foreground">
        {strength && (
          <>
            {i18n._(STRENGTH_LABELS[strength.score] as MessageDescriptor)} ·{" "}
            {entropyBits !== undefined ? (
              <Trans>{bits} bits of entropy</Trans>
            ) : strength.capped ? (
              <Trans>at least {bits} bits</Trans>
            ) : (
              <Trans>{bits} bits</Trans>
            )}
          </>
        )}
      </p>
    </div>
  );
}
