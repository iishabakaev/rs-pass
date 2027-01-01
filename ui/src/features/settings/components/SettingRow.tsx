import type { ReactNode } from "react";

interface SettingRowProps {
  id: string;
  label: ReactNode;
  description?: ReactNode;
  children: ReactNode;
}

export function SettingRow({ id, label, description, children }: SettingRowProps) {
  return (
    <div className="flex items-center justify-between gap-6 px-4 py-3">
      <div className="min-w-0">
        <p id={id} className="text-sm font-medium">
          {label}
        </p>
        {description && <p className="text-xs text-muted-foreground">{description}</p>}
      </div>
      <div className="flex w-36 shrink-0 justify-end md:w-44">{children}</div>
    </div>
  );
}
