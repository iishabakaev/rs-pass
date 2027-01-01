import { Plural, Trans, useLingui } from "@lingui/react/macro";
import { Link } from "@tanstack/react-router";
import { ErrorText } from "@/components/ErrorText";
import { Section } from "@/components/Section";
import { Button } from "@/components/ui/button";
import { VaultBadge } from "@/components/VaultBadge";
import type { DuplicateGroup } from "@/lib/backend";
import { useDuplicateGroups } from "../api/duplicates";
import { useDuplicateCleanup } from "../hooks/useDuplicateCleanup";
import { CleanUpDuplicatesDialog } from "./CleanUpDuplicatesDialog";
import { KindIcon } from "./KindIcon";

/** Identical items in the vaults (Password health); hidden while there are none. */
export function DuplicateItems() {
  const { data: groups = [], error } = useDuplicateGroups();
  const cleanup = useDuplicateCleanup(groups);
  if (error) return <ErrorText error={error} />;
  if (groups.length === 0) return null;
  return (
    <Section
      id="duplicate-items"
      title={<Trans>Duplicate items</Trans>}
      description={
        <Trans>
          Identical in every field, for example after importing a file twice. The newest copy stays;
          the others go to trash.
        </Trans>
      }
      action={
        cleanup.toTrash > 0 && (
          <CleanUpDuplicatesDialog
            count={cleanup.toTrash}
            pending={cleanup.pending}
            onConfirm={() => void cleanup.cleanUpAll()}
          />
        )
      }
      as="ul"
    >
      {groups.map((group) => (
        <DuplicateGroupRow
          key={group.items.map((i) => i.id).join(" ")}
          group={group}
          readOnly={cleanup.readOnly.has(group.vault_id)}
          pending={cleanup.pending}
          onKeepNewest={() => void cleanup.keepNewest(group)}
        />
      ))}
    </Section>
  );
}

interface DuplicateGroupRowProps {
  group: DuplicateGroup;
  readOnly: boolean;
  pending: boolean;
  onKeepNewest: () => void;
}

function DuplicateGroupRow({ group, readOnly, pending, onKeepNewest }: DuplicateGroupRowProps) {
  const { t } = useLingui();
  const [kept] = group.items;
  if (!kept) return null;
  const title = kept.title;
  const copies = group.items.length;
  return (
    <li className="flex flex-wrap items-center gap-x-3 gap-y-1 py-1 pr-2">
      <Link
        to="/items/$itemId"
        params={{ itemId: kept.id }}
        className="flex min-w-0 flex-1 basis-56 items-center gap-3 px-4 py-1.5 outline-none hover:bg-accent focus-visible:ring-2 focus-visible:ring-ring"
      >
        <KindIcon kind={kept.kind} className="text-muted-foreground" />
        <span className="min-w-0 flex-1">
          <span className="block truncate font-medium">{title}</span>
          {kept.subtitle && (
            <span className="block truncate text-xs text-muted-foreground">{kept.subtitle}</span>
          )}
        </span>
        <VaultBadge id={group.vault_id} />
        <span className="shrink-0 text-xs text-muted-foreground">
          <Plural value={copies} one="# copy" other="# copies" />
        </span>
      </Link>
      {readOnly ? (
        <span className="px-4 text-xs text-muted-foreground">
          <Trans>Read-only vault: stays as is</Trans>
        </span>
      ) : (
        <Button
          variant="ghost"
          size="sm"
          className="ml-auto max-md:min-h-11"
          aria-label={t`Keep newest, trash the rest: ${title}`}
          disabled={pending}
          onClick={onKeepNewest}
        >
          <Trans>Keep newest, trash the rest</Trans>
        </Button>
      )}
    </li>
  );
}
