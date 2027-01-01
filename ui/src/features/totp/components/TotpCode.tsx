import { useLingui } from "@lingui/react/macro";
import { CopyIcon } from "lucide-react";
import { ErrorText } from "@/components/ErrorText";
import { IconButton } from "@/components/IconButton";
import { TOTP_CODE_FIELD } from "@/lib/backend";
import { useClipboard } from "@/lib/clipboard";
import { useTotpCode } from "../hooks/useTotpCode";

const RADIUS = 9;
const CIRCUMFERENCE = 2 * Math.PI * RADIUS;

export function TotpCode({ itemId }: { itemId: string }) {
  const { t } = useLingui();
  const { code, period, remaining, error } = useTotpCode(itemId);
  const { copyField } = useClipboard();
  if (error) return <ErrorText error={error} />;
  if (!code) return <span className="text-muted-foreground">…</span>;
  const half = Math.ceil(code.length / 2);
  const urgent = remaining <= 5;

  return (
    <span className="flex items-center gap-3">
      <span className="font-mono text-lg tracking-widest tabular-nums">
        <span aria-hidden>
          {code.slice(0, half)} {code.slice(half)}
        </span>
        <span className="sr-only">{code}</span>
      </span>
      <svg
        viewBox="0 0 24 24"
        className="size-6 -rotate-90"
        role="img"
        aria-label={t`${remaining} seconds left`}
      >
        <circle cx="12" cy="12" r={RADIUS} className="fill-none stroke-muted" strokeWidth="3" />
        <circle
          cx="12"
          cy="12"
          r={RADIUS}
          className={urgent ? "fill-none stroke-destructive" : "fill-none stroke-brand"}
          strokeWidth="3"
          strokeDasharray={CIRCUMFERENCE}
          strokeDashoffset={CIRCUMFERENCE * (1 - remaining / period)}
          style={{ transition: "stroke-dashoffset 1s linear" }}
        />
      </svg>
      {/* Not a live region: a code changing every 30 s must not interrupt; the ring has the label. */}
      <span aria-hidden className="w-6 text-xs tabular-nums text-muted-foreground">
        {remaining}
      </span>
      <IconButton
        variant="ghost"
        size="icon-sm"
        label={t`Copy code`}
        onClick={() => copyField(itemId, TOTP_CODE_FIELD)}
      >
        <CopyIcon />
      </IconButton>
    </span>
  );
}
