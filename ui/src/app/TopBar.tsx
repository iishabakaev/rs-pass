import { useLingui } from "@lingui/react/macro";
import { Link, useRouterState } from "@tanstack/react-router";
import { cn } from "cn";
import { ArrowLeftRightIcon, ImportIcon, LockIcon } from "lucide-react";
import { BrandMark } from "@/components/BrandMark";
import { IconButton } from "@/components/IconButton";
import { buttonVariants } from "@/components/ui/button";
import { SyncNowButton } from "@/features/sync/components/SyncNowButton";
import { useLockVault } from "@/features/vault/hooks/useLockVault";
import { canImportFiles, usePlatform } from "@/lib/platform";
import { useNavBarStore } from "./nav-bar";

function useTabTitle(): string {
  const { t } = useLingui();
  const section = useRouterState({ select: (s) => s.location.pathname.split("/")[1] });
  const desktop = usePlatform() === "desktop";
  const titles: Record<string, string> = {
    items: t`Items`,
    generator: t`Generator`,
    health: t`Health`,
    settings: t`Settings`,
    transfer: desktop ? t`Import & export` : t`Import`,
  };
  return titles[section ?? ""] ?? "";
}

/** Default trailing items: Sync now, Lock, plus Import & export (desktop) or Import (mobile). */
function TopBarActions() {
  const { t } = useLingui();
  const lock = useLockVault();
  const platform = usePlatform();
  const desktop = platform === "desktop";
  return (
    <>
      {canImportFiles(platform) && (
        <Link
          to="/transfer"
          aria-label={desktop ? t`Import & export` : t`Import`}
          className={buttonVariants({ variant: "ghost", size: "icon-lg" })}
        >
          {desktop ? <ArrowLeftRightIcon className="size-5" /> : <ImportIcon className="size-5" />}
        </Link>
      )}
      <SyncNowButton />
      <IconButton variant="ghost" size="icon-lg" onClick={() => void lock()} label={t`Lock`}>
        <LockIcon className="size-5" />
      </IconButton>
    </>
  );
}

/**
 * Phones and narrow windows: one navigation bar per screen (mobile.md § Layout). The screen
 * title is centred on iOS (the app mark at the start of tab screens) and leading elsewhere; item
 * screens put Back or Cancel at the start and may replace the trailing actions.
 */
export function TopBar() {
  const { start, title, end } = useNavBarStore();
  const tabTitle = useTabTitle();
  const centred = usePlatform() === "ios";
  const side = centred ? "flex flex-1 basis-0" : "flex shrink-0";
  return (
    <header className="flex h-14 shrink-0 items-center gap-1 border-b px-2">
      <div className={cn(side, "items-center")}>
        {start ?? (centred && <BrandMark decorative className="ml-2 size-5" />)}
      </div>
      <h1
        className={cn(
          "min-w-0 truncate font-semibold",
          centred ? "max-w-[60%] text-center" : "flex-1",
          !start && !centred && "px-2",
        )}
      >
        {title ?? tabTitle}
      </h1>
      <div className={cn(side, "items-center justify-end")}>{end ?? <TopBarActions />}</div>
    </header>
  );
}
