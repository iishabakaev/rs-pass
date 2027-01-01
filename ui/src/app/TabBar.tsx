import { useLingui } from "@lingui/react/macro";
import { Link } from "@tanstack/react-router";
import {
  HeartPulseIcon,
  KeyRoundIcon,
  type LucideIcon,
  SettingsIcon,
  WandSparklesIcon,
} from "lucide-react";
import type { NavTarget } from "./nav-targets";

function TabLink({ to, icon: Icon, label }: { to: NavTarget; icon: LucideIcon; label: string }) {
  return (
    <Link
      to={to}
      // Active: brand indicator on top and a bolder brand icon (HIG, Material); the label stays
      // foreground: brand text on the bar would fall below 4.5:1.
      className="relative flex min-h-14 flex-1 flex-col items-center justify-center gap-0.5 text-xs text-muted-foreground outline-none focus-visible:ring-2 focus-visible:ring-ring focus-visible:ring-inset data-[status=active]:font-medium data-[status=active]:text-foreground data-[status=active]:before:absolute data-[status=active]:before:inset-x-5 data-[status=active]:before:top-0 data-[status=active]:before:h-0.5 data-[status=active]:before:rounded-b-full data-[status=active]:before:bg-brand data-[status=active]:[&_svg]:stroke-[2.5] data-[status=active]:[&_svg]:text-brand"
    >
      <Icon aria-hidden className="size-5" />
      {label}
    </Link>
  );
}

/** Phones and narrow windows: bottom tab bar (mobile.md § Layout). */
export function TabBar() {
  const { t } = useLingui();
  return (
    <nav
      aria-label={t`Main`}
      className="flex shrink-0 border-t bg-background pb-[env(safe-area-inset-bottom)]"
    >
      <TabLink to="/items" icon={KeyRoundIcon} label={t`Items`} />
      <TabLink to="/generator" icon={WandSparklesIcon} label={t`Generator`} />
      <TabLink to="/health" icon={HeartPulseIcon} label={t`Health`} />
      <TabLink to="/settings" icon={SettingsIcon} label={t`Settings`} />
    </nav>
  );
}
