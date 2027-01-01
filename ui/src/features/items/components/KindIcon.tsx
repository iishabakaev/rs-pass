import { cn } from "cn";
import type { ItemKind } from "@/lib/backend";
import { KINDS } from "../types/kinds";

export function KindIcon({ kind, className }: { kind: ItemKind; className?: string }) {
  const Icon = KINDS[kind].icon;
  return <Icon aria-hidden className={cn("size-4 shrink-0", className)} />;
}
