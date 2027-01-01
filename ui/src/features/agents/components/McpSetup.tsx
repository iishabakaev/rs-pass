import { Trans, useLingui } from "@lingui/react/macro";
import { Copy } from "lucide-react";
import { IconButton } from "@/components/IconButton";
import { useClipboard } from "@/lib/clipboard";

const CONFIG = `{ "mcpServers": { "rs-pass": { "command": "rs-pass", "args": ["mcp"] } } }`;

/** The agent host starts `rs-pass mcp` (the CLI) itself; this is what its MCP config needs. */
export function McpSetup() {
  const { t } = useLingui();
  const { copyValue } = useClipboard();
  return (
    <section className="flex flex-col gap-2">
      <p className="text-sm text-muted-foreground">
        <Trans>Add rs-pass to the agent's MCP servers (the rs-pass CLI must be installed):</Trans>
      </p>
      <div className="flex items-center gap-2 rounded-lg border px-3 py-2">
        <code className="min-w-0 flex-1 truncate font-mono text-xs">{CONFIG}</code>
        <IconButton variant="ghost" size="icon" label={t`Copy`} onClick={() => copyValue(CONFIG)}>
          <Copy />
        </IconButton>
      </div>
    </section>
  );
}
