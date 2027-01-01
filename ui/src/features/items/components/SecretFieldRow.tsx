import { useLingui } from "@lingui/react/macro";
import { EyeIcon, EyeOffIcon } from "lucide-react";
import { IconButton } from "@/components/IconButton";
import type { FieldRef } from "@/lib/backend";
import { toastError } from "@/lib/backend-errors";
import { useClipboard } from "@/lib/clipboard";
import { useReveal } from "../hooks/useReveal";
import { FieldRow } from "./FieldRow";

interface SecretFieldRowProps {
  itemId: string;
  field: FieldRef;
  label: string;
  mono?: boolean;
}

export function SecretFieldRow({ itemId, field, label, mono = true }: SecretFieldRowProps) {
  const { t } = useLingui();
  const { value, toggle } = useReveal(itemId, field);
  const { copyField } = useClipboard();
  const shown = value !== null;

  return (
    <FieldRow
      label={label}
      mono={mono && shown}
      onCopy={() => copyField(itemId, field)}
      actions={
        <IconButton
          variant="ghost"
          size="icon-sm"
          aria-pressed={shown}
          label={shown ? t`Hide ${label}` : t`Reveal ${label}`}
          onClick={() => toggle().catch(toastError)}
        >
          {shown ? <EyeOffIcon /> : <EyeIcon />}
        </IconButton>
      }
    >
      {shown ? (
        value
      ) : (
        <>
          <span aria-hidden>••••••••••••</span>
          <span className="sr-only">{t`Hidden`}</span>
        </>
      )}
    </FieldRow>
  );
}
