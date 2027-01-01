import { useStore } from "@tanstack/react-form";
import type { FormEvent, KeyboardEvent } from "react";
import { useAppForm } from "@/components/form/app-form";
import type { ItemKind } from "@/lib/backend";
import { useSaveItem } from "../api/items";
import { formValuesToInput, type ItemFormValues, itemFormSchema } from "../types/item-form";
import { useUnsavedGuard } from "./useUnsavedGuard";

interface ItemFormOptions {
  kind: ItemKind;
  itemId: string | null;
  revision?: string;
  vault?: string;
  initial: ItemFormValues;
  onSaved: (id: string) => void;
  onCancel: () => void;
}

/** Item form state, save, unsaved-changes guard and the `<form>` submit / key handlers. */
export function useItemForm({
  kind,
  itemId,
  revision,
  vault,
  initial,
  onSaved,
  onCancel,
}: ItemFormOptions) {
  const save = useSaveItem();
  const form = useAppForm({
    defaultValues: initial,
    validators: { onChange: itemFormSchema },
    onSubmit: async ({ value }) => {
      const result = await save.run(itemId, formValuesToInput(kind, value), revision, vault);
      if (!result.ok) return;
      allowLeave();
      onSaved(result.value);
    },
  });
  const dirty = useStore(form.store, (s) => !s.isDefaultValue);
  const { blocker, allowLeave } = useUnsavedGuard(dirty);

  const submit = (e: FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    void form.handleSubmit();
  };
  const keyDown = (e: KeyboardEvent<HTMLFormElement>) => {
    if (e.defaultPrevented || e.nativeEvent.isComposing) return;
    // Portalled popups (dialogs, selects) bubble through React; only act on the form's own DOM.
    if (!e.currentTarget.contains(e.target as Node)) return;
    if (e.key === "Escape") onCancel();
    if (e.key === "Enter" && (e.metaKey || e.ctrlKey)) {
      e.preventDefault();
      void form.handleSubmit();
    }
  };
  return { form, save, blocker, submit, keyDown };
}
