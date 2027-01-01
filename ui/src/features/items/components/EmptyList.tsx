import { Trans, useLingui } from "@lingui/react/macro";
import { Link, useNavigate } from "@tanstack/react-router";
import type { ReactNode } from "react";
import { Button, buttonVariants } from "@/components/ui/button";
import type { ItemKind } from "@/lib/backend";
import { canImportFiles, usePlatform } from "@/lib/platform";
import { useNewItemMenu } from "../stores/new-item-menu";
import { KINDS } from "../types/kinds";
import type { ItemsSearch } from "../types/search";

/** "Logins" → "logins" for running text; names like "SSH keys" or "OpenBao" keep their case. */
const inSentence = (plural: string) =>
  /^\p{Lu}[\p{Ll}-]*(\s|$)/u.test(plural) ? plural[0]?.toLowerCase() + plural.slice(1) : plural;

/** What an empty list says, with a way forward where there is one. */
export function EmptyList({ search }: { search: ItemsSearch }) {
  const q = search.q?.trim();
  const { kind, tag } = search;

  // The search box's own × clears it.
  if (q)
    return (
      <Empty>
        <Trans>No matches for “{q}”.</Trans>
      </Empty>
    );
  if (search.view === "trash")
    return (
      <Empty>
        <Trans>Trash is empty.</Trans>
      </Empty>
    );
  // Passkeys come from websites (browser extension) or an import, not from a form here.
  if (search.view === "passkeys")
    return (
      <Empty>
        <Trans>No logins with passkeys.</Trans>
      </Empty>
    );
  if (search.view === "favorites")
    return (
      <Empty>
        <Trans>No favorites yet. Star an item to find it here.</Trans>
      </Empty>
    );
  if (kind) return <NoKindItems kind={kind} />;
  if (tag)
    return (
      <Empty>
        <Trans>No items tagged “{tag}”.</Trans>
      </Empty>
    );
  return <NoItems />;
}

function NoKindItems({ kind }: { kind: ItemKind }) {
  const { i18n } = useLingui();
  const navigate = useNavigate();
  const plural = inSentence(i18n._(KINDS[kind].plural));
  const label = i18n._(KINDS[kind].label);
  return (
    <Empty
      action={
        <Button
          variant="outline"
          onClick={() =>
            navigate({ to: "/items/new", search: (prev) => ({ ...prev, type: kind }) })
          }
        >
          <Trans>New {label}</Trans>
        </Button>
      }
    >
      <Trans>No {plural} yet.</Trans>
    </Empty>
  );
}

function NoItems() {
  const openNewItem = useNewItemMenu((s) => s.setOpen);
  const importing = canImportFiles(usePlatform());
  return (
    <Empty
      action={
        <>
          <Button onClick={() => openNewItem(true)}>
            <Trans>Add your first item</Trans>
          </Button>
          {importing && (
            <Link to="/transfer" className={buttonVariants({ variant: "link" })}>
              <Trans>Import passwords</Trans>
            </Link>
          )}
        </>
      }
    >
      <Trans>No items yet.</Trans>
    </Empty>
  );
}

function Empty({ children, action }: { children: ReactNode; action?: ReactNode }) {
  return (
    <div className="flex flex-col items-center gap-3 p-4 text-center">
      <p className="text-sm text-muted-foreground">{children}</p>
      {action && <div className="flex flex-wrap justify-center gap-2">{action}</div>}
    </div>
  );
}
