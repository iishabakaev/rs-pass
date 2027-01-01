import { useMutation } from "@tanstack/react-query";
import { backend, type SecretFileOptions } from "@/lib/backend";

export function useSecretFileTransform() {
  return useMutation({
    mutationFn: ({ vault, options }: { vault: string; options: SecretFileOptions }) =>
      backend.secretsTransform(vault, options),
    networkMode: "always",
    gcTime: 0,
  });
}
