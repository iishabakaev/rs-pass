import { Plural, useLingui } from "@lingui/react/macro";
import { CheckCheckIcon, StarIcon, StarOffIcon, Trash2Icon, Undo2Icon, XIcon } from "lucide-react";
import { IconButton } from "@/components/IconButton";
import type { ItemSummary } from "@/lib/backend";
import { useBulkActions } from "../hooks/useBulkActions";
import type { Selection } from "../hooks/useSelection";
import { BulkMoveDialog } from "./BulkMoveDialog";
import { BulkTagDialog } from "./BulkTagDialog";
import { PurgeItemsDialog } from "./PurgeItemsDialog";

interface BulkBarProps {
  selection: Selection;
  /** Visible rows; the selected ones are acted on. */
  items: ItemSummary[];
  trash: boolean;
}

type BulkActions = ReturnType<typeof useBulkActions>;

/** Actions on the selected items. Items of read-only vaults are left out (and said so). */
export function BulkBar({ selection, items, trash }: BulkBarProps) {
  const { t } = useLingui();
  const actions = useBulkActions(selection, items);
  const { count, skipped } = actions;

  return (
    <div
      role="toolbar"
      aria-label={t`Selected items`}
      className="flex flex-wrap items-center border-b bg-muted/40 px-1 md:gap-0.5 md:px-2 md:py-0.5"
    >
      <span className="mr-auto px-1 text-sm font-medium" aria-live="polite">
        <Plural value={count} one="# selected" other="# selected" />
      </span>
      {/* Icons only: labelled buttons need three rows in the list column (tooltips name them). */}
      <IconButton variant="ghost" label={t`Select all`} onClick={selection.selectAll}>
        <CheckCheckIcon />
      </IconButton>
      {trash ? (
        <TrashActions actions={actions} onDone={selection.clear} />
      ) : (
        <ListActions actions={actions} onDone={selection.clear} />
      )}
      <IconButton variant="ghost" label={t`Cancel selection`} onClick={selection.clear}>
        <XIcon />
      </IconButton>
      {skipped > 0 && (
        <p role="note" className="w-full px-1 text-xs text-muted-foreground">
          <Plural
            value={skipped}
            one="# item is in a read-only vault and stays unchanged."
            other="# items are in read-only vaults and stay unchanged."
          />
        </p>
      )}
    </div>
  );
}

function TrashActions({ actions, onDone }: { actions: BulkActions; onDone: () => void }) {
  const { t } = useLingui();
  const { ids, run } = actions;
  return (
    <>
      <IconButton
        variant="ghost"
        label={t`Restore`}
        disabled={!ids.length}
        onClick={() => run("restore")}
      >
        <Undo2Icon />
      </IconButton>
      <PurgeItemsDialog
        ids={ids}
        onDone={onDone}
        trigger={
          <IconButton
            variant="ghost"
            className="text-destructive hover:text-destructive"
            label={t`Delete permanently`}
            disabled={!ids.length}
          >
            <Trash2Icon />
          </IconButton>
        }
      />
    </>
  );
}

function ListActions({ actions, onDone }: { actions: BulkActions; onDone: () => void }) {
  const { t } = useLingui();
  const { ids, tags, favorite, run, moveToTrash } = actions;
  return (
    <>
      <IconButton
        variant="ghost"
        label={favorite ? t`Favorite` : t`Unfavorite`}
        disabled={!ids.length}
        onClick={() => run({ set_favorite: favorite })}
      >
        {favorite ? <StarIcon /> : <StarOffIcon />}
      </IconButton>
      <BulkTagDialog ids={ids} tags={tags} onDone={onDone} />
      <BulkMoveDialog ids={ids} onDone={onDone} />
      <IconButton
        variant="ghost"
        label={t`Move to trash`}
        disabled={!ids.length}
        onClick={moveToTrash}
      >
        <Trash2Icon />
      </IconButton>
    </>
  );
}
