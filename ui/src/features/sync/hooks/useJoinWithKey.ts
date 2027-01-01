import { plural } from "@lingui/core/macro";
import { useLingui } from "@lingui/react/macro";
import { type FormEvent, useRef, useState } from "react";
import { toast } from "sonner";
import { BackendError, backend } from "@/lib/backend";
import { errorMessage } from "@/lib/backend-errors";
import { useSecretAction } from "@/lib/secret-action";
import { normalizeSecretKey } from "@/lib/secret-key";

/** Location, master password and Secret Key for joining from a folder or a server. */
export function useJoinWithKey(source: "folder" | "server", onJoined: () => void) {
  const { i18n } = useLingui();
  const [folder, setFolder] = useState<string | null>(null);
  const server = useRef<HTMLInputElement>(null);
  const [serverReady, setServerReady] = useState(false);
  const [vaultId, setVaultId] = useState("");
  const [password, setPassword] = useState("");
  const [secretKey, setSecretKey] = useState("");
  const join = useSecretAction((pw: string, key: string) =>
    source === "folder"
      ? backend.syncJoin(pw, key)
      : backend.syncJoinServer(server.current?.value ?? "", vaultId, pw, key),
  );
  const located = source === "folder" ? Boolean(folder) : Boolean(serverReady && vaultId);
  const submit = async (e: FormEvent) => {
    e.preventDefault();
    const result = await join.run(password, normalizeSecretKey(secretKey));
    setPassword("");
    if (result.ok) {
      if (server.current) server.current.value = "";
      setServerReady(false);
      setSecretKey("");
      const failed = result.value?.failed.length ?? 0;
      if (failed > 0)
        toast.warning(
          plural(failed, {
            one: "# more vault of this folder did not join. Try again in Settings → Sync → Get vaults from another device.",
            other:
              "# more vaults of this folder did not join. Try again in Settings → Sync → Get vaults from another device.",
          }),
          {
            description: result.value?.failed
              .map(({ vault, error }) => {
                const reason = i18n._(errorMessage(new BackendError(error.code, error.diagnostic)));
                return [vault, reason, error.diagnostic].filter(Boolean).join(": ");
              })
              .join(" "),
          },
        );
      onJoined();
    }
  };

  return {
    folder,
    setFolder,
    serverFields: { server, setServerReady, vaultId, setVaultId },
    password,
    setPassword,
    secretKey,
    setSecretKey,
    join,
    located,
    submit,
  };
}
