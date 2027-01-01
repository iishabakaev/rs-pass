import { useAppForm } from "@/components/form/app-form";
import type { SecretFileCommand } from "@/lib/backend";
import { editorOptions } from "../types/editor";
import { fileCommandSchema } from "../types/file-command";

export function useFileCommandForm(disabled: boolean, onRun: (command: SecretFileCommand) => void) {
  return useAppForm({
    defaultValues: { program: "", arguments: "" },
    validators: { onChange: fileCommandSchema },
    onSubmit: ({ value }) => {
      if (!disabled) onRun(editorOptions(value));
    },
  });
}
