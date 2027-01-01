import { cn } from "cn";
import type { ItemKind } from "@/lib/backend";
import { useItemIconUrl } from "../api/icons";
import { KindIcon } from "./KindIcon";

/** Site icon of a login when website icons are on (asked for by the list or detail view with
 * `useItemIcons`), else the kind icon. Decorative: the row or heading carries the name. White
 * backdrop keeps dark icons visible in the dark theme. */
export function ItemIcon({
  id,
  kind,
  className,
}: {
  id: string;
  kind: ItemKind;
  className?: string;
}) {
  const url = useItemIconUrl(id);
  if (!url) return <KindIcon kind={kind} className={className} />;
  return (
    <img
      src={url}
      alt=""
      draggable={false}
      className={cn("size-4 shrink-0 rounded-sm bg-white object-contain p-px", className)}
    />
  );
}
