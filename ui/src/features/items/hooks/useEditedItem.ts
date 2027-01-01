import { useLingui } from "@lingui/react/macro";
import { useQuery } from "@tanstack/react-query";
import type { ItemKind } from "@/lib/backend";
import { itemQuery } from "../api/items";
import { KINDS } from "../types/kinds";

/** Item being edited (none for a new one), its effective kind and the editor heading. */
export function useEditedItem(itemId: string | undefined, kind: ItemKind) {
  const { t, i18n } = useLingui();
  const { data: item, error } = useQuery({
    ...itemQuery(itemId ?? ""),
    enabled: itemId !== undefined,
  });
  const effectiveKind = item?.kind ?? kind;
  const kindLabel = i18n._(KINDS[effectiveKind].label);
  // Label stays a standalone word: kind names mix common nouns and proper names (SSH, OpenBao).
  const title = item ? t`Edit item: ${kindLabel}` : t`New item: ${kindLabel}`;
  return { item, error, effectiveKind, title };
}
