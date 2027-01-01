import { Trans, useLingui } from "@lingui/react/macro";
import { Link } from "@tanstack/react-router";
import { PencilIcon, StarIcon, Undo2Icon } from "lucide-react";
import { IconButton } from "@/components/IconButton";
import { Button } from "@/components/ui/button";
import { DropdownMenuItem } from "@/components/ui/dropdown-menu";
import type { ItemDetail, VaultSummary } from "@/lib/backend";
import { useWideLayout } from "@/lib/wide-layout";
import { useItemActions } from "../hooks/useItemActions";
import { type ItemDialog, useItemDialogs } from "../hooks/useItemDialogs";
import { ItemHistoryDialog } from "./ItemHistoryDialog";
import { ItemMoreMenu } from "./ItemMoreMenu";
import { MoveItemDialog } from "./MoveItemDialog";
import { PurgeItemButton } from "./PurgeItemButton";

/** `readOnly`: viewer in the item's vault; changes are disabled (the detail view says why).
 * Edit · favorite · history · move · "…" (with Move to trash last); phones show favorite, "…"
 * (with history and move) and Edit, in the navigation bar. */
export function ItemActions({ item, readOnly }: { item: ItemDetail; readOnly: boolean }) {
  const wide = useWideLayout();
  const { openers, ...dialogs } = useItemDialogs(item);
  const actions = useItemActions(item, readOnly);

  if (item.trashed_at) {
    return (
      <TrashedItemActions
        title={item.title}
        readOnly={readOnly}
        onRestore={actions.restoreItem}
        onPurge={actions.purgeItem}
      />
    );
  }

  const edit = <EditItemButton itemId={item.id} readOnly={readOnly} wide={wide} />;

  return (
    <div className="flex items-center gap-1">
      {wide && edit}
      <FavoriteButton
        favorite={item.favorite}
        disabled={readOnly || actions.saving}
        onToggle={actions.toggleFavorite}
      />
      {wide &&
        openers.map(({ icon: Icon, label, open }) => (
          <IconButton key={label} variant="ghost" size="icon" label={label} onClick={open}>
            <Icon />
          </IconButton>
        ))}
      <ItemMoreMenu item={item} readOnly={readOnly} onTrash={() => void actions.moveToTrash()}>
        {!wide &&
          openers.map(({ icon: Icon, label, open }) => (
            <DropdownMenuItem key={label} onClick={open}>
              <Icon />
              {label}
            </DropdownMenuItem>
          ))}
      </ItemMoreMenu>
      {!wide && edit}
      <ItemDialogs item={item} readOnly={readOnly} {...dialogs} />
    </div>
  );
}

function TrashedItemActions({
  title,
  readOnly,
  onRestore,
  onPurge,
}: {
  title: string;
  readOnly: boolean;
  onRestore: () => void;
  onPurge: () => void;
}) {
  return (
    <div className="flex gap-2">
      <Button variant="outline" disabled={readOnly} onClick={() => onRestore()}>
        <Undo2Icon />
        <Trans>Restore</Trans>
      </Button>
      <PurgeItemButton disabled={readOnly} title={title} onConfirm={onPurge} />
    </div>
  );
}

function EditItemButton({
  itemId,
  readOnly,
  wide,
}: {
  itemId: string;
  readOnly: boolean;
  wide: boolean;
}) {
  return (
    <Button
      // The navigation bar holds text actions (Back, Cancel, Save) unfilled.
      variant={wide ? "default" : "ghost"}
      disabled={readOnly}
      nativeButton={readOnly}
      render={
        readOnly ? undefined : (
          <Link to="/items/$itemId/edit" params={{ itemId }} search={(prev) => prev} />
        )
      }
    >
      <PencilIcon />
      <Trans>Edit</Trans>
    </Button>
  );
}

function FavoriteButton({
  favorite,
  disabled,
  onToggle,
}: {
  favorite: boolean;
  disabled: boolean;
  onToggle: () => void;
}) {
  const { t } = useLingui();
  return (
    <IconButton
      variant="ghost"
      size="icon"
      aria-pressed={favorite}
      label={favorite ? t`Remove from favorites` : t`Add to favorites`}
      disabled={disabled}
      onClick={() => onToggle()}
    >
      <StarIcon className={favorite ? "fill-favorite text-favorite" : undefined} />
    </IconButton>
  );
}

/** History and Move to vault; Move only when `others` is not empty. */
function ItemDialogs({
  item,
  readOnly,
  others,
  dialog,
  setDialog,
}: {
  item: ItemDetail;
  readOnly: boolean;
  others: VaultSummary[];
  dialog: ItemDialog | null;
  setDialog: (dialog: ItemDialog | null) => void;
}) {
  return (
    <>
      <ItemHistoryDialog
        itemId={item.id}
        readOnly={readOnly}
        open={dialog === "history"}
        onOpenChange={(open) => setDialog(open ? "history" : null)}
      />
      {others.length > 0 && (
        <MoveItemDialog
          item={item}
          others={others}
          open={dialog === "move"}
          onOpenChange={(open) => setDialog(open ? "move" : null)}
        />
      )}
    </>
  );
}
