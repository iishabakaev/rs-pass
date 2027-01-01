import { t } from "@lingui/core/macro";
import { editorOptions, editorSchema } from "./editor";

export const fileCommandSchema = editorSchema.refine(
  (value) => editorOptions(value).args.some((argument) => argument.includes("{}")),
  {
    path: ["arguments"],
    error: () => t`Include ${"{}"} in at least one argument for the temporary file path.`,
  },
);
