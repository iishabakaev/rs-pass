import { t } from "@lingui/core/macro";
import { z } from "zod";
import type { SecretFileEditor } from "@/lib/backend";

const hasHiddenCharacters = (value: string) =>
  /\p{Cc}|[\u00ad\u061c\u180e\u200b-\u200f\u2028-\u202e\u2060-\u2064\u2066-\u206f\ufeff\ufff9-\ufffb\u{e0000}-\u{e007f}]/u.test(
    value,
  );
const absolutePath = (value: string) =>
  value.startsWith("/") || /^[A-Za-z]:[\\/]/u.test(value) || /^\\\\[^\\]+\\[^\\]+/u.test(value);

export function editorOptions(value: { program: string; arguments: string }): SecretFileEditor {
  return {
    program: value.program,
    args:
      value.arguments === ""
        ? []
        : value.arguments.split("\n").filter((argument) => argument !== ""),
  };
}

export const editorSchema = z
  .object({
    program: z.string().refine((value) => absolutePath(value) && !hasHiddenCharacters(value), {
      error: () => t`Use an absolute executable path without control or invisible characters.`,
    }),
    arguments: z.string().refine((value) => !value.split("\n").some(hasHiddenCharacters), {
      error: () => t`Use one literal argument per line, without control or invisible characters.`,
    }),
  })
  .refine(
    (value) => {
      const { program, args } = editorOptions(value);
      const bytes = new TextEncoder().encode(program + args.join("")).length;
      return args.length <= 16 && bytes <= 4096;
    },
    {
      path: ["arguments"],
      error: () => t`Use at most 16 arguments and 4096 UTF-8 bytes in total.`,
    },
  );
