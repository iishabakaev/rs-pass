import { Plural, Trans, useLingui } from "@lingui/react/macro";
import { TagIcon } from "lucide-react";
import { useId } from "react";
import { ErrorText } from "@/components/ErrorText";
import { IconButton } from "@/components/IconButton";
import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogContent,
  DialogFooter,
  DialogHeader,
  DialogTitle,
  DialogTrigger,
} from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { useBulkTag } from "../hooks/useBulkTag";

interface BulkTagDialogProps {
  ids: string[];
  /** Tags on the selected items: offered for removal. */
  tags: string[];
  onDone: () => void;
}

export function BulkTagDialog({ ids, tags, onDone }: BulkTagDialogProps) {
  const { t } = useLingui();
  const { batch, open, setOpen, tag, setTag, run } = useBulkTag(ids, onDone);
  const count = ids.length;
  return (
    <Dialog open={open} onOpenChange={setOpen}>
      <DialogTrigger render={<IconButton variant="ghost" label={t`Tags`} disabled={count === 0} />}>
        <TagIcon />
      </DialogTrigger>
      <DialogContent>
        <DialogHeader>
          <DialogTitle>
            <Plural value={count} one="Tags of # item" other="Tags of # items" />
          </DialogTitle>
        </DialogHeader>
        <AddTagForm
          tag={tag}
          onTagChange={setTag}
          busy={batch.isPending}
          onAdd={(name) => run({ add_tag: name })}
        />
        {tags.length > 0 && (
          <RemoveTagList
            tags={tags}
            busy={batch.isPending}
            onRemove={(name) => run({ remove_tag: name })}
          />
        )}
        <ErrorText error={batch.error} />
        <DialogFooter>
          <Button variant="outline" onClick={() => setOpen(false)}>
            <Trans>Close</Trans>
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

interface AddTagFormProps {
  tag: string;
  onTagChange: (tag: string) => void;
  busy: boolean;
  onAdd: (tag: string) => void;
}

function AddTagForm({ tag, onTagChange, busy, onAdd }: AddTagFormProps) {
  const { t } = useLingui();
  const inputId = useId();
  return (
    <form
      className="flex items-end gap-2"
      onSubmit={(e) => {
        e.preventDefault();
        if (tag.trim()) onAdd(tag.trim());
      }}
    >
      <div className="flex min-w-0 flex-1 flex-col gap-2">
        <Label htmlFor={inputId}>{t`Add tag`}</Label>
        <Input id={inputId} value={tag} onChange={(e) => onTagChange(e.target.value)} />
      </div>
      <Button type="submit" disabled={!tag.trim() || busy}>
        <Trans>Add</Trans>
      </Button>
    </form>
  );
}

interface RemoveTagListProps {
  tags: string[];
  busy: boolean;
  onRemove: (tag: string) => void;
}

function RemoveTagList({ tags, busy, onRemove }: RemoveTagListProps) {
  const { t } = useLingui();
  return (
    <section className="flex flex-col gap-2">
      <h3 className="text-sm font-medium">
        <Trans>Remove a tag</Trans>
      </h3>
      <ul className="flex flex-wrap gap-2">
        {tags.map((name) => (
          <li key={name}>
            <Button
              variant="outline"
              size="sm"
              disabled={busy}
              onClick={() => onRemove(name)}
              aria-label={t`Remove tag ${name}`}
            >
              {name} ×
            </Button>
          </li>
        ))}
      </ul>
    </section>
  );
}
