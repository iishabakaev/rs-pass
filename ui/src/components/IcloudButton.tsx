import { Trans } from "@lingui/react/macro";
import { CloudIcon } from "lucide-react";
import { Button } from "@/components/ui/button";

/** "Use iCloud Drive": rs-pass's own folder there, the same on every Apple device. */
export function IcloudButton({
  disabled,
  variant,
  onClick,
}: {
  disabled?: boolean;
  variant?: "default" | "outline";
  onClick: () => void;
}) {
  return (
    <Button
      type="button"
      variant={variant}
      className="self-start"
      disabled={disabled}
      onClick={onClick}
    >
      <CloudIcon />
      <Trans>Use iCloud Drive</Trans>
    </Button>
  );
}
