import { useLingui } from "@lingui/react/macro";
import { Link } from "@tanstack/react-router";
import { cn } from "cn";
import { ChevronRightIcon } from "lucide-react";
import type { SettingsSection, SettingsSectionId } from "../types/section";

interface SettingsNavProps {
  sections: SettingsSection[];
  /** Two columns: the open section, highlighted. Without it: the narrow grouped list. */
  current?: SettingsSectionId;
}

/** Section links: left column from 1024 px, otherwise a list screen with one row per section. */
export function SettingsNav({ sections, current }: SettingsNavProps) {
  const { t } = useLingui();
  const list = current === undefined;
  return (
    <nav aria-label={t`Settings sections`}>
      <ul
        className={cn(
          "flex flex-col",
          list ? "divide-y overflow-hidden rounded-xl border bg-card" : "gap-1",
        )}
      >
        {sections.map(({ id, label }) => (
          <li key={id}>
            <Link
              to="/settings"
              search={{ section: id }}
              aria-current={id === current ? "page" : undefined}
              className={cn(
                "flex items-center gap-2 text-sm outline-none focus-visible:ring-2 focus-visible:ring-ring",
                list
                  ? "min-h-11 px-4 py-3 hover:bg-accent focus-visible:ring-inset"
                  : "rounded-lg px-3 py-2 text-muted-foreground hover:bg-accent hover:text-foreground aria-[current=page]:bg-accent aria-[current=page]:font-medium aria-[current=page]:text-foreground",
              )}
            >
              <span className="flex-1">{label}</span>
              {list && <ChevronRightIcon aria-hidden className="size-4 text-muted-foreground" />}
            </Link>
          </li>
        ))}
      </ul>
    </nav>
  );
}
