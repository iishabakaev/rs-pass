import { Trans, useLingui } from "@lingui/react/macro";
import { ServerIcon } from "lucide-react";
import { useRef, useState } from "react";
import { PasswordInput } from "@/components/PasswordInput";
import { Button } from "@/components/ui/button";
import { Label } from "@/components/ui/label";
import { ManagedServerChoice } from "./ManagedServerChoice";

interface ServerAttachFormProps {
  /** No vault picked. */
  disabled: boolean;
  pending: boolean;
  /** Resolves once attached; errors are shown by the caller. */
  onSubmit: (server: string, token: string) => Promise<unknown>;
}

/** Attach to a self-hosted sync server; the token is needed only by servers that ask for one. */
export function ServerAttachForm({ disabled, pending, onSubmit }: ServerAttachFormProps) {
  const { t } = useLingui();
  const server = useRef<HTMLInputElement>(null);
  const token = useRef<HTMLInputElement>(null);
  const [ready, setReady] = useState(false);

  return (
    <form
      className="flex flex-col gap-3"
      onSubmit={(e) => {
        e.preventDefault();
        if (!server.current || !token.current) return;
        const request = onSubmit(server.current.value, token.current.value);
        token.current.value = "";
        request.then(
          () => {
            if (server.current) server.current.value = "";
            setReady(false);
          },
          () => {},
        );
      }}
    >
      <div className="flex flex-col gap-2">
        <Label htmlFor="sync-server">{t`Sync server address`}</Label>
        <PasswordInput
          ref={server}
          id="sync-server"
          inputMode="url"
          autoComplete="off"
          spellCheck={false}
          placeholder="https://sync.example.org"
          disabled={pending}
          onChange={(e) => setReady(Boolean(e.target.value.trim()))}
        />
        <ManagedServerChoice
          onChoose={(url) => {
            if (server.current) server.current.value = url;
            setReady(true);
          }}
        />
      </div>
      <div className="flex flex-col gap-2">
        <Label htmlFor="sync-token">{t`Registration token (if the server requires one)`}</Label>
        <PasswordInput id="sync-token" autoComplete="off" ref={token} disabled={pending} />
      </div>
      <Button type="submit" className="self-start" disabled={disabled || !ready || pending}>
        <ServerIcon />
        {pending ? <Trans>Connecting…</Trans> : <Trans>Connect to server</Trans>}
      </Button>
    </form>
  );
}
