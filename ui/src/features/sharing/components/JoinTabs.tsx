import { Trans } from "@lingui/react/macro";
import type { ReactNode } from "react";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";

interface JoinTabsProps {
  /** Folder pane and its tab label; none: no Folder tab. */
  folder?: { label: ReactNode; pane: ReactNode };
  server: ReactNode;
  direct?: ReactNode;
  onTabChange: () => void;
}

/** Folder | Server | Direct for joining vaults; a single offered source shows without tabs. */
export function JoinTabs({ folder, server, direct, onTabChange }: JoinTabsProps) {
  if (!folder && !direct) return server;
  return (
    <Tabs defaultValue={folder ? "folder" : "server"} onValueChange={onTabChange}>
      <TabsList>
        {folder && <TabsTrigger value="folder">{folder.label}</TabsTrigger>}
        <TabsTrigger value="server">
          <Trans>Server</Trans>
        </TabsTrigger>
        {direct && (
          <TabsTrigger value="direct">
            <Trans>Direct</Trans>
          </TabsTrigger>
        )}
      </TabsList>
      {folder && (
        <TabsContent value="folder" className="flex flex-col gap-2 pt-2">
          {folder.pane}
        </TabsContent>
      )}
      <TabsContent value="server" className="pt-2">
        {server}
      </TabsContent>
      {direct && (
        <TabsContent value="direct" className="pt-2">
          {direct}
        </TabsContent>
      )}
    </Tabs>
  );
}
