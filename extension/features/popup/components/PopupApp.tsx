import { Trans } from "@lingui/react/macro";
import { Button } from "@ui/components/ui/button";
import { useState } from "react";
import { IOS_SAFARI } from "@/lib/ios-safari";
import { useStatus } from "../api/bridge-queries";
import { errorCode } from "../error-text";
import { useDesktopEvents } from "../hooks/useDesktopEvents";
import { DiagnosticsView } from "./DiagnosticsView";
import { NotRunningView } from "./NotRunningView";
import { PairView } from "./PairView";
import { PopupShell } from "./PopupShell";
import { SafariVaultView } from "./SafariVaultView";
import { VaultView } from "./VaultView";

function StatusView({ autoFocus }: { autoFocus: boolean }) {
  const status = useStatus();
  if (status.isPending) {
    return (
      <p className="text-muted-foreground" role="status">
        <Trans>Connecting to rs-pass…</Trans>
      </p>
    );
  }
  if (status.isError) {
    return (
      <NotRunningView
        autoFocus={autoFocus}
        code={errorCode(status.error)}
        onRetry={() => void status.refetch()}
      />
    );
  }
  if (!status.data.paired) return <PairView autoFocus={autoFocus} />;
  return (
    <VaultView
      autoFocus={autoFocus}
      key={String(status.data.unlocked)}
      unlocked={status.data.unlocked}
    />
  );
}

export function PopupApp() {
  useDesktopEvents();
  const [view, setView] = useState<"initial" | "diagnostics" | "returned">("initial");
  return (
    <PopupShell
      action={
        view !== "diagnostics" && (
          <Button
            variant="ghost"
            size="sm"
            autoFocus={view === "returned"}
            onClick={() => setView("diagnostics")}
          >
            <Trans>Diagnostics</Trans>
          </Button>
        )
      }
    >
      {view === "diagnostics" ? (
        <DiagnosticsView onBack={() => setView("returned")} />
      ) : IOS_SAFARI ? (
        <SafariVaultView />
      ) : (
        <StatusView autoFocus={view === "initial"} />
      )}
    </PopupShell>
  );
}
