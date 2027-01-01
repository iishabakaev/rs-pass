import { useLingui } from "@lingui/react/macro";
import type { RefObject } from "react";
import { PasswordInput } from "@/components/PasswordInput";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { ManagedServerChoice } from "./ManagedServerChoice";

interface JoinServer {
  server: RefObject<HTMLInputElement | null>;
  setServerReady: (ready: boolean) => void;
  vaultId: string;
  setVaultId: (id: string) => void;
}

export function JoinServerFields({ server, setServerReady, vaultId, setVaultId }: JoinServer) {
  const { t } = useLingui();
  return (
    <>
      <div className="flex flex-col gap-2">
        <Label htmlFor="join-server">{t`Sync server address`}</Label>
        <PasswordInput
          id="join-server"
          ref={server}
          inputMode="url"
          autoComplete="off"
          spellCheck={false}
          placeholder="https://sync.example.org"
          onChange={(e) => setServerReady(Boolean(e.target.value.trim()))}
        />
        <ManagedServerChoice
          onChoose={(url) => {
            if (server.current) server.current.value = url;
            setServerReady(true);
          }}
        />
      </div>
      <div className="flex flex-col gap-2">
        <Label htmlFor="join-vault-id">{t`Vault ID`}</Label>
        <Input
          id="join-vault-id"
          autoComplete="off"
          spellCheck={false}
          className="font-mono"
          value={vaultId}
          onChange={(e) => setVaultId(e.target.value)}
        />
      </div>
    </>
  );
}
