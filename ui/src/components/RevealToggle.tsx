import { useLingui } from "@lingui/react/macro";
import { EyeIcon, EyeOffIcon } from "lucide-react";
import { IconButton } from "@/components/IconButton";

/** Eye button beside a secret input; keeps focus in the input, which hides it again on blur. */
export function RevealToggle({ visible, onToggle }: { visible: boolean; onToggle: () => void }) {
  const { t } = useLingui();
  return (
    <IconButton
      type="button"
      variant="outline"
      size="icon"
      aria-pressed={visible}
      label={visible ? t`Hide` : t`Show`}
      onMouseDown={(e) => e.preventDefault()}
      onClick={onToggle}
    >
      {visible ? <EyeOffIcon /> : <EyeIcon />}
    </IconButton>
  );
}
