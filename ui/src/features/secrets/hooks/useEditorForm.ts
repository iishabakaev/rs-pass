import { useAppForm } from "@/components/form/app-form";
import type { SecretFileEditor } from "@/lib/backend";
import { editorOptions, editorSchema } from "../types/editor";

export function useEditorForm(disabled: boolean, onEdit: (editor: SecretFileEditor) => void) {
  return useAppForm({
    defaultValues: { program: "", arguments: "" },
    validators: { onChange: editorSchema },
    onSubmit: ({ value }) => {
      if (!disabled) onEdit(editorOptions(value));
    },
  });
}
