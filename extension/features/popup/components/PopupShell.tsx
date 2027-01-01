import type { ReactNode } from "react";

export function PopupShell({ children, action }: { children: ReactNode; action?: ReactNode }) {
  return (
    <main className="flex max-h-[600px] w-[360px] max-w-full flex-col gap-3 overflow-y-auto p-3 text-sm">
      <div className="flex shrink-0 items-center justify-between gap-2">
        <h1 className="font-semibold text-base">rs-pass</h1>
        {action}
      </div>
      {children}
    </main>
  );
}
