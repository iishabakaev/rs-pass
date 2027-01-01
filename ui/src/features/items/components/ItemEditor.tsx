import { useLingui } from "@lingui/react/macro";
import { ErrorText } from "@/components/ErrorText";
import { Page } from "@/components/Page";
import { VaultSelect } from "@/components/VaultSelect";
import type { ItemKind } from "@/lib/backend";
import { useVaultChoice } from "@/lib/vaults";
import { useEditedItem } from "../hooks/useEditedItem";
import type { GeneratorSlot } from "../types/generator-slot";
import { detailToFormValues, emptyFormValues } from "../types/item-form";
import type { NavBarSlot } from "../types/nav-bar-slot";
import { ItemForm } from "./ItemForm";
import { KindIcon } from "./KindIcon";

interface ItemEditorProps {
  /** Edit when set; otherwise create a new item of `kind`. */
  itemId?: string;
  kind?: ItemKind;
  /** New item: preselected vault (the one being viewed); personal when absent. */
  vault?: string;
  renderGenerator?: GeneratorSlot;
  navBar?: NavBarSlot;
  onDone: (id: string | null) => void;
}

export function ItemEditor({
  itemId,
  kind = "login",
  vault,
  renderGenerator,
  navBar,
  onDone,
}: ItemEditorProps) {
  const { t } = useLingui();
  const {
    vaults,
    many,
    vault: chosen,
    setVault,
  } = useVaultChoice(vault, {
    writableOnly: true,
  });
  const { item, error, effectiveKind, title } = useEditedItem(itemId, kind);
  if (itemId && !item) return error ? <ErrorText error={error} /> : null;

  return (
    <Page>
      {navBar?.({ title: item?.title ?? t`New item` })}
      <h1 className="max-md:hidden flex items-center gap-3 text-xl font-semibold">
        <KindIcon kind={effectiveKind} className="size-5" />
        {title}
      </h1>
      {!itemId && many && (
        <VaultSelect label={t`Vault`} vaults={vaults} value={chosen} onChange={setVault} />
      )}
      <ItemForm
        key={item?.id ?? effectiveKind}
        kind={effectiveKind}
        itemId={item?.id ?? null}
        revision={item?.revision}
        vault={chosen}
        initial={item ? detailToFormValues(item) : emptyFormValues()}
        storedSecrets={item?.secrets ?? []}
        renderGenerator={renderGenerator}
        navBar={navBar}
        onSaved={onDone}
        onCancel={() => onDone(itemId ?? null)}
      />
    </Page>
  );
}
