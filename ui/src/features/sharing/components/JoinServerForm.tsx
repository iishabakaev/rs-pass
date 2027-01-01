import { Trans, useLingui } from "@lingui/react/macro";
import { useEffect, useId, useRef, useState } from "react";
import { ErrorText } from "@/components/ErrorText";
import { PasswordInput } from "@/components/PasswordInput";
import { Button } from "@/components/ui/button";
import { Label } from "@/components/ui/label";
import { Textarea } from "@/components/ui/textarea";
import type { VaultsJoined } from "@/lib/backend";
import { useJoinSharedServer } from "../api/sharing";
import { JoinedVaults } from "./JoinedVaults";

/** Vault IDs typed or pasted: one per line, or separated by spaces or commas. */
const vaultIdsOf = (text: string) => text.split(/[\s,]+/).filter(Boolean);

/** Server address and vault IDs: from the owner, or from Settings → Sync → “Add a device…” on
 * the other device. */
export function JoinServerForm() {
  const { t } = useLingui();
  const id = useId();
  const join = useJoinSharedServer();
  const server = useRef<HTMLInputElement>(null);
  const [ready, setReady] = useState(false);
  const [vaultIds, setVaultIds] = useState("");
  const [result, setResult] = useState<VaultsJoined>();
  useEffect(() => {
    const input = server.current;
    return () => {
      if (input) input.value = "";
    };
  }, []);
  return (
    <form
      className="flex flex-col gap-2"
      onSubmit={async (e) => {
        e.preventDefault();
        if (join.pending || !server.current?.value.trim()) return;
        const request = join.run(server.current.value, vaultIdsOf(vaultIds));
        server.current.value = "";
        setReady(false);
        setResult(undefined);
        const response = await request;
        if (response.ok) setResult(response.value);
      }}
    >
      <Label htmlFor={`${id}-server`}>{t`Sync server address`}</Label>
      <PasswordInput
        id={`${id}-server`}
        ref={server}
        inputMode="url"
        autoComplete="off"
        spellCheck={false}
        placeholder="https://sync.example.org"
        disabled={join.pending}
        onChange={(e) => setReady(Boolean(e.target.value.trim()))}
      />
      <Label htmlFor={`${id}-vault`}>{t`Vault IDs, one per line`}</Label>
      <Textarea
        id={`${id}-vault`}
        rows={2}
        autoComplete="off"
        spellCheck={false}
        className="font-mono text-xs"
        value={vaultIds}
        onChange={(e) => setVaultIds(e.target.value)}
      />
      <Button
        type="submit"
        className="self-start"
        disabled={!ready || !vaultIds.trim() || join.pending}
      >
        <Trans>Join</Trans>
      </Button>
      <ErrorText error={join.error} />
      <JoinedVaults result={result} />
    </form>
  );
}
