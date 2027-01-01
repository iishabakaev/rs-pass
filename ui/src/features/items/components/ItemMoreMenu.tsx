import { useLingui } from "@lingui/react/macro";
import { useNavigate } from "@tanstack/react-router";
import {
  CopyPlusIcon,
  EllipsisIcon,
  ExternalLinkIcon,
  KeyRoundIcon,
  Trash2Icon,
} from "lucide-react";
import { type ReactNode, useState } from "react";
import { IconButton } from "@/components/IconButton";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuSeparator,
  DropdownMenuShortcut,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";
import type { ItemDetail } from "@/lib/backend";
import { shortcutLabel } from "@/lib/shortcuts";
import { openItemUrl } from "../api/items";
import { DuplicateItemDialog } from "./DuplicateItemDialog";

interface ItemMoreMenuProps {
  item: ItemDetail;
  readOnly: boolean;
  onTrash: () => void;
  /** Items listed first (phones: the header actions that do not fit the navigation bar). */
  children?: ReactNode;
}

/** Website actions of a login with a URL, Duplicate, and Move to trash last. */
export function ItemMoreMenu({ item, readOnly, onTrash, children }: ItemMoreMenuProps) {
  const { t } = useLingui();
  const navigate = useNavigate();
  const [duplicating, setDuplicating] = useState(false);
  const urls = item.fields.urls;
  const website = item.kind === "login" && Array.isArray(urls) && urls.length > 0;
  return (
    <>
      <DropdownMenu>
        <DropdownMenuTrigger
          render={<IconButton variant="ghost" size="icon" label={t`More actions`} />}
        >
          <EllipsisIcon />
        </DropdownMenuTrigger>
        <DropdownMenuContent align="end" className="w-64">
          {children}
          {website && <WebsiteMenuItems itemId={item.id} />}
          <DropdownMenuItem disabled={readOnly} onClick={() => setDuplicating(true)}>
            <CopyPlusIcon />
            {t`Duplicate`}
          </DropdownMenuItem>
          <DropdownMenuSeparator />
          <DropdownMenuItem variant="destructive" disabled={readOnly} onClick={onTrash}>
            <Trash2Icon />
            {t`Move to trash`}
            <DropdownMenuShortcut className="max-md:hidden">
              {shortcutLabel("CmdOrCtrl+Backspace")}
            </DropdownMenuShortcut>
          </DropdownMenuItem>
        </DropdownMenuContent>
      </DropdownMenu>
      <DuplicateItemDialog
        item={item}
        open={duplicating}
        onOpenChange={setDuplicating}
        onDone={(id) =>
          navigate({ to: "/items/$itemId", params: { itemId: id }, search: (prev) => prev })
        }
      />
    </>
  );
}

function WebsiteMenuItems({ itemId }: { itemId: string }) {
  const { t } = useLingui();
  return (
    <>
      <DropdownMenuItem onClick={() => openItemUrl(itemId, "website")}>
        <ExternalLinkIcon />
        {t`Open website`}
      </DropdownMenuItem>
      <DropdownMenuItem onClick={() => openItemUrl(itemId, "change_password")}>
        <KeyRoundIcon />
        {t`Change password on website`}
      </DropdownMenuItem>
    </>
  );
}
