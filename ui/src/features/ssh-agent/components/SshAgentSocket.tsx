import { Trans, useLingui } from "@lingui/react/macro";
import { Copy } from "lucide-react";
import { IconButton } from "@/components/IconButton";
import { useClipboard } from "@/lib/clipboard";

/** How to point OpenSSH at the agent: shell line on macOS/Linux, fixed pipe on Windows. */
export function SshAgentSocket({ socket, envLine }: { socket: string; envLine: string | null }) {
  const { t } = useLingui();
  const { copyValue } = useClipboard();
  if (!envLine) {
    return (
      <p className="text-sm text-muted-foreground">
        <Trans>OpenSSH for Windows uses the agent pipe {socket} automatically.</Trans>
      </p>
    );
  }
  return (
    <section className="flex flex-col gap-2">
      <p className="text-sm text-muted-foreground">
        <Trans>
          Add this line to your shell profile, or set IdentityAgent to the socket path in
          ~/.ssh/config:
        </Trans>
      </p>
      <div className="flex items-center gap-2 rounded-lg border px-3 py-2">
        <code className="min-w-0 flex-1 truncate font-mono text-xs">{envLine}</code>
        <IconButton variant="ghost" size="icon" label={t`Copy`} onClick={() => copyValue(envLine)}>
          <Copy />
        </IconButton>
      </div>
    </section>
  );
}
