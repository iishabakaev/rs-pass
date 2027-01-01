import { Trans } from "@lingui/react/macro";
import { type ReactNode, useState } from "react";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { useFolderSources } from "@/lib/folder-sources";

export type Transport = "folder" | "server" | "direct";

interface TransportTabsProps {
  /** Offer the synced-folder pane (desktop and Android; iCloud Drive on iOS). */
  folder: boolean;
  /** One pane per transport; only the open one is mounted. */
  panes: Record<Transport, ReactNode>;
  configured?: Transport[];
}

/** Folder | Server | Direct, one pane at a time: joining a vault and setting up its sync. */
export function TransportTabs({ folder, panes, configured = [] }: TransportTabsProps) {
  const [open, setOpen] = useState<Transport>(folder ? "folder" : "server");
  const { picker } = useFolderSources();
  const available = (["folder", "server", "direct"] as const).filter(
    (method) => (method !== "folder" || folder) && !configured.includes(method),
  );
  if (!available.length) return null;
  const labels = {
    folder: picker ? <Trans>Folder</Trans> : "iCloud",
    server: <Trans>Server</Trans>,
    direct: <Trans>Direct</Trans>,
  };
  return (
    <Tabs
      value={available.includes(open) ? open : available[0]}
      onValueChange={(v) => setOpen(v as Transport)}
    >
      <TabsList>
        {available.map((method) => (
          <TabsTrigger key={method} value={method}>
            {labels[method]}
          </TabsTrigger>
        ))}
      </TabsList>
      {available.map((method) => (
        <TabsContent key={method} value={method} className="pt-4">
          {panes[method]}
        </TabsContent>
      ))}
    </Tabs>
  );
}
