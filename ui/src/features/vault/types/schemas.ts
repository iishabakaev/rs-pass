import { t } from "@lingui/core/macro";
import { z } from "zod";
import { normalizeSecretKey } from "@/lib/secret-key";

const MIN_PASSWORD_LENGTH = 12;

export const createVaultSchema = z
  .object({
    password: z.string().min(MIN_PASSWORD_LENGTH, {
      error: () => t`Use at least ${MIN_PASSWORD_LENGTH} characters.`,
    }),
    confirm: z.string(),
  })
  .refine((v) => v.password === v.confirm, {
    path: ["confirm"],
    error: () => t`Passwords do not match.`,
  });

const SECRET_KEY = /^RP1(-[A-Z2-7]{5}){4}-[A-Z2-7]{6}$/;

export const unlockSchema = z.object({
  password: z.string().min(1, { error: () => t`Enter your master password.` }),
  secretKey: z
    .string()
    .transform(normalizeSecretKey)
    .refine((v) => v === "" || SECRET_KEY.test(v), {
      error: () => t`Secret Key format: RP1-XXXXX-XXXXX-XXXXX-XXXXX-XXXXXX.`,
    }),
});
