import { useLingui } from "@lingui/react/macro";
import { useState } from "react";
import { ErrorText } from "@/components/ErrorText";
import type { ItemKind } from "@/lib/backend";
import { useItemForm } from "../hooks/useItemForm";
import type { GeneratorSlot } from "../types/generator-slot";
import type { ItemFormValues } from "../types/item-form";
import type { NavBarSlot } from "../types/nav-bar-slot";
import { CustomFieldsEditor } from "./CustomFieldsEditor";
import { ItemFormActions } from "./ItemFormActions";
import { ItemMetaFields } from "./ItemMetaFields";
import { KindFields } from "./KindFields";
import { UnsavedChangesDialog } from "./UnsavedChangesDialog";

interface ItemFormProps {
  kind: ItemKind;
  itemId: string | null;
  revision?: string;
  /** Target vault of a new item; personal when absent. */
  vault?: string;
  initial: ItemFormValues;
  storedSecrets: string[];
  renderGenerator?: GeneratorSlot;
  navBar?: NavBarSlot;
  onSaved: (id: string) => void;
  onCancel: () => void;
}

export function ItemForm({
  kind,
  itemId,
  revision,
  vault,
  initial,
  storedSecrets,
  renderGenerator,
  navBar,
  onSaved,
  onCancel,
}: ItemFormProps) {
  const { t } = useLingui();
  // A background refetch must not rebase an open draft onto a newer revision.
  const [opened] = useState({ initial, revision, storedSecrets });
  const { form, save, blocker, submit, keyDown } = useItemForm({
    kind,
    itemId,
    vault,
    initial: opened.initial,
    revision: opened.revision,
    onSaved,
    onCancel,
  });

  return (
    <form className="flex flex-col gap-5" onSubmit={submit} onKeyDown={keyDown}>
      <form.AppField name="title">
        {(field) => <field.TextField label={t`Title`} autoFocus />}
      </form.AppField>
      <KindFields
        form={form}
        kind={kind}
        itemId={itemId}
        storedSecrets={opened.storedSecrets}
        renderGenerator={renderGenerator}
      />
      <ItemMetaFields form={form} kind={kind} />
      <CustomFieldsEditor form={form} itemId={itemId} />
      <ErrorText error={save.error} />
      <ItemFormActions form={form} pending={save.pending} navBar={navBar} onCancel={onCancel} />
      <UnsavedChangesDialog
        open={blocker.status === "blocked"}
        onDiscard={() => blocker.proceed?.()}
        onKeepEditing={() => blocker.reset?.()}
      />
    </form>
  );
}
