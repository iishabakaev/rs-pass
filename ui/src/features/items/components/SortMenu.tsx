import { useLingui } from "@lingui/react/macro";
import { ArrowDownUpIcon } from "lucide-react";
import { IconButton } from "@/components/IconButton";
import {
  DropdownMenu,
  DropdownMenuCheckboxItem,
  DropdownMenuContent,
  DropdownMenuGroup,
  DropdownMenuLabel,
  DropdownMenuRadioGroup,
  DropdownMenuRadioItem,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";
import { type ItemSort, useListPrefs } from "../stores/list-prefs";

export function SortMenu() {
  const { t } = useLingui();
  const { sort, recentSection, set } = useListPrefs();
  const labels: Record<ItemSort, string> = {
    title: t`Title`,
    recent: t`Recently used`,
    modified: t`Modified`,
    created: t`Created`,
  };
  return (
    <DropdownMenu>
      <DropdownMenuTrigger
        render={
          <IconButton
            variant="outline"
            size="icon"
            className="shrink-0 max-md:size-11"
            label={t`Sort items`}
            title={labels[sort]}
          />
        }
      >
        <ArrowDownUpIcon />
      </DropdownMenuTrigger>
      <DropdownMenuContent align="end" className="w-56">
        <DropdownMenuGroup>
          <DropdownMenuLabel>{t`Sort by`}</DropdownMenuLabel>
          <DropdownMenuRadioGroup value={sort} onValueChange={(v) => set({ sort: v as ItemSort })}>
            {(Object.keys(labels) as ItemSort[]).map((value) => (
              <DropdownMenuRadioItem key={value} value={value}>
                {labels[value]}
              </DropdownMenuRadioItem>
            ))}
          </DropdownMenuRadioGroup>
        </DropdownMenuGroup>
        <DropdownMenuSeparator />
        <DropdownMenuCheckboxItem
          checked={recentSection}
          onCheckedChange={(checked) => set({ recentSection: checked })}
        >
          {t`Show recently used in All items`}
        </DropdownMenuCheckboxItem>
      </DropdownMenuContent>
    </DropdownMenu>
  );
}
