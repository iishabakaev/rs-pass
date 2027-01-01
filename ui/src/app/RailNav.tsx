import { Trans, useLingui } from "@lingui/react/macro";
import { Link } from "@tanstack/react-router";
import {
  ArrowLeftRightIcon,
  HeartPulseIcon,
  ImportIcon,
  KeyRoundIcon,
  LockIcon,
  type LucideIcon,
  SettingsIcon,
  WandSparklesIcon,
} from "lucide-react";
import { IconButton } from "@/components/IconButton";
import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip";
import { SyncNowButton } from "@/features/sync/components/SyncNowButton";
import { useLockVault } from "@/features/vault/hooks/useLockVault";
import { canImportFiles, usePlatform } from "@/lib/platform";
import { shortcutLabel } from "@/lib/shortcuts";
import { type NavTarget, railTargets } from "./nav-targets";

function NavLink({ to, icon: Icon, label }: { to: NavTarget; icon: LucideIcon; label: string }) {
  const index = railTargets(canImportFiles(usePlatform())).indexOf(to) + 1;
  return (
    <Tooltip>
      <TooltipTrigger
        render={
          <Link
            to={to}
            aria-label={label}
            className="flex size-10 items-center justify-center rounded-lg text-muted-foreground outline-none hover:bg-accent hover:text-foreground focus-visible:ring-2 focus-visible:ring-ring data-[status=active]:bg-accent data-[status=active]:text-brand"
          />
        }
      >
        <Icon className="size-5" />
      </TooltipTrigger>
      <TooltipContent side="right">
        {label} ({shortcutLabel(`CmdOrCtrl+${index}`)})
      </TooltipContent>
    </Tooltip>
  );
}

/** Wide windows: left rail with every screen, Sync now and Lock. */
export function RailNav() {
  const { t } = useLingui();
  const lock = useLockVault();
  const platform = usePlatform();
  const desktop = platform === "desktop";
  const lockKeys = shortcutLabel("CmdOrCtrl+Shift+L");
  return (
    <nav
      aria-label={t`Main`}
      className="flex w-14 shrink-0 flex-col items-center gap-1 border-r py-3"
    >
      <NavLink to="/items" icon={KeyRoundIcon} label={t`Items`} />
      <NavLink to="/generator" icon={WandSparklesIcon} label={t`Generator`} />
      <NavLink to="/health" icon={HeartPulseIcon} label={t`Password health`} />
      {canImportFiles(platform) && (
        <NavLink
          to="/transfer"
          icon={desktop ? ArrowLeftRightIcon : ImportIcon}
          label={desktop ? t`Import & export` : t`Import`}
        />
      )}
      <NavLink to="/settings" icon={SettingsIcon} label={t`Settings`} />
      <div className="mt-auto">
        <SyncNowButton side="right" />
      </div>
      <IconButton
        variant="ghost"
        size="icon-lg"
        side="right"
        onClick={() => void lock()}
        label={t`Lock (${lockKeys})`}
      >
        <LockIcon className="size-5" />
        <span className="sr-only">
          <Trans>Lock</Trans>
        </span>
      </IconButton>
    </nav>
  );
}
