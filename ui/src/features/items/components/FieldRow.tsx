import { useLingui } from "@lingui/react/macro";
import { cn } from "cn";
import { CopyIcon } from "lucide-react";
import type { ReactNode } from "react";
import { IconButton } from "@/components/IconButton";

interface FieldRowProps {
  label: string;
  children: ReactNode;
  mono?: boolean;
  actions?: ReactNode;
  onCopy?: () => void;
}

export function FieldRow({ label, children, mono, actions, onCopy }: FieldRowProps) {
  const { t } = useLingui();
  return (
    // `dl` allows one `div` per name-value group: dt, value dd, actions dd.
    <div className="group grid grid-cols-[minmax(0,1fr)_auto] gap-x-3 px-4 py-2.5">
      <dt className="text-xs text-muted-foreground">{label}</dt>
      <dd
        className={cn(
          "col-start-1 mt-0.5 text-sm break-words whitespace-pre-wrap",
          mono && "font-mono",
        )}
      >
        {children}
      </dd>
      <dd className="col-start-2 row-span-2 row-start-1 flex items-center gap-1 self-center">
        {actions}
        {onCopy && (
          <IconButton variant="ghost" size="icon-sm" onClick={onCopy} label={t`Copy ${label}`}>
            <CopyIcon />
          </IconButton>
        )}
      </dd>
    </div>
  );
}
