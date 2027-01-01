import { cn } from "cn";
import type { ReactNode } from "react";

/** Free content (forms, buttons) as one padded block of a `Section` body. */
export function SectionContent({
  className,
  children,
}: {
  className?: string;
  children: ReactNode;
}) {
  return <div className={cn("flex flex-col gap-4 p-4", className)}>{children}</div>;
}
