import { useLingui } from "@lingui/react/macro";
import { useNavigate } from "@tanstack/react-router";
import { PlusIcon } from "lucide-react";
import { useEffect } from "react";
import { IconButton } from "@/components/IconButton";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";
import { ITEM_KINDS } from "@/lib/backend";
import { useNewItemMenu } from "../stores/new-item-menu";
import { KINDS } from "../types/kinds";
import { KindIcon } from "./KindIcon";

/** Android phones: a floating action button above the tab bar instead of a toolbar button. */
const FLOATING =
  "fixed right-[calc(1rem+env(safe-area-inset-right))] bottom-[calc(3.5rem+env(safe-area-inset-bottom)+1rem)] z-10 size-14 rounded-full shadow-lg [&_svg:not([class*='size-'])]:size-6";

export function NewItemMenu({ floating = false }: { floating?: boolean }) {
  const { t, i18n } = useLingui();
  const navigate = useNavigate();
  const { open, setOpen } = useNewItemMenu();
  // A menu left open by an unmount must not pop up on the next screen.
  useEffect(() => () => setOpen(false), [setOpen]);
  return (
    <DropdownMenu open={open} onOpenChange={setOpen}>
      <DropdownMenuTrigger
        render={
          <IconButton size="icon" className={floating ? FLOATING : undefined} label={t`New item`} />
        }
      >
        <PlusIcon />
      </DropdownMenuTrigger>
      <DropdownMenuContent align="end" side={floating ? "top" : "bottom"} className="w-56">
        {ITEM_KINDS.map((kind) => (
          <DropdownMenuItem
            key={kind}
            onClick={() =>
              navigate({ to: "/items/new", search: (prev) => ({ ...prev, type: kind }) })
            }
          >
            <KindIcon kind={kind} />
            {i18n._(KINDS[kind].label)}
          </DropdownMenuItem>
        ))}
      </DropdownMenuContent>
    </DropdownMenu>
  );
}
