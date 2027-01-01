import { Trans } from "@lingui/react/macro";
import { Link } from "@tanstack/react-router";
import { Section } from "@/components/Section";
import type { SyncConflictView } from "@/lib/backend";

/** Concurrent edits: the later value won; the other one is in the item's history. */
export function ConflictList({ conflicts }: { conflicts: SyncConflictView[] }) {
  if (conflicts.length === 0) return null;
  return (
    <Section
      title={<Trans>Edited on two devices at once</Trans>}
      description={
        <Trans>
          The later edit was kept. Open the item's history to review or restore the other value.
        </Trans>
      }
      level={3}
      as="ul"
    >
      {conflicts.map((c) => (
        <li key={`${c.displaced_version}-${c.displaced_device}`} className="px-3 py-2 text-sm">
          {c.item ? (
            <Link
              to="/items/$itemId"
              params={{ itemId: c.item.id }}
              className="font-medium underline-offset-4 hover:underline"
            >
              {c.item.title}
            </Link>
          ) : (
            <span className="text-muted-foreground">
              <Trans>Deleted item</Trans>
            </span>
          )}
          {c.secret && (
            <span className="ml-2 text-xs text-muted-foreground">
              <Trans>secret field</Trans>
            </span>
          )}
        </li>
      ))}
    </Section>
  );
}
