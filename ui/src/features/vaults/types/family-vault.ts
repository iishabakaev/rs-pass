import { t } from "@lingui/core/macro";
import { z } from "zod";

export const familyVaultSchema = z.object({
  name: z.string().refine(
    (value) => {
      const length = [...value.trim()].length;
      return length >= 1 && length <= 64;
    },
    { error: () => t`Use 1–64 characters.` },
  ),
});
