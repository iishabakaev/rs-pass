import { Trans, useLingui } from "@lingui/react/macro";
import { type ReactNode, useMemo } from "react";
import { ErrorText } from "@/components/ErrorText";
import { Page } from "@/components/Page";
import { Badge } from "@/components/ui/badge";
import { VaultBadge } from "@/components/VaultBadge";
import type { CustomField, ItemDetail } from "@/lib/backend";
import { useCanWrite } from "@/lib/vaults";
import { useWideLayout } from "@/lib/wide-layout";
import { useItemIcons } from "../api/icons";
import { useItem } from "../api/items";
import { KINDS } from "../types/kinds";
import type { NavBarSlot } from "../types/nav-bar-slot";
import { Attachments } from "./Attachments";
import { ItemActions } from "./ItemActions";
import { ItemFields } from "./ItemFields";
import { ItemIcon } from "./ItemIcon";

import { WifiQr } from "./WifiQr";

interface ItemDetailViewProps {
  itemId: string;
  renderTotp?: (item: ItemDetail, editable: boolean) => ReactNode;
  renderCustomHotp?: (field: CustomField, editable: boolean, id: string) => ReactNode;
  renderHotpAuthority?: (itemId: string, editable: boolean) => ReactNode;
  navBar?: NavBarSlot;
}

export function ItemDetailView({
  itemId,
  renderTotp,
  renderCustomHotp,
  renderHotpAuthority,
  navBar,
}: ItemDetailViewProps) {
  const { i18n } = useLingui();
  const { data: item, error } = useItem(itemId);
  const readOnly = !useCanWrite(item?.vault_id);
  const wide = useWideLayout();
  const login = item?.kind === "login" ? item.id : null;
  useItemIcons(useMemo(() => (login ? [login] : []), [login]));
  if (error)
    return (
      <div className="p-4 md:p-6">
        <ErrorText error={error} />
      </div>
    );
  if (!item) return null;
  const dateTime = (iso: string) => i18n.date(iso, { dateStyle: "medium", timeStyle: "short" });
  const created = dateTime(item.created);
  const modified = dateTime(item.modified);
  const trashed = item.trashed_at && dateTime(item.trashed_at);
  const actions = <ItemActions item={item} readOnly={readOnly} />;
  // Phones: the actions of a live item are the navigation bar's trailing items.
  const inBar = !wide && !item.trashed_at;

  return (
    <Page as="article">
      {navBar?.({ title: item.title, end: inBar ? actions : undefined })}
      <header className="flex flex-wrap items-start gap-4">
        <span className="flex size-12 items-center justify-center rounded-xl bg-muted">
          <ItemIcon id={item.id} kind={item.kind} className="size-6" />
        </span>
        <ItemHeading item={item} />
        {!inBar && actions}
      </header>
      <ItemNotices readOnly={readOnly} trashed={trashed} />
      {!item.trashed_at &&
        (item.hotp || item.custom.some((field) => field.hotp)) &&
        renderHotpAuthority?.(item.id, !readOnly)}
      <ItemFields
        item={item}
        renderTotp={item.trashed_at ? undefined : renderTotp}
        renderCustomHotp={
          item.trashed_at || !renderCustomHotp
            ? undefined
            : (field, editable) => renderCustomHotp(field, editable, item.id)
        }
        editable={!readOnly && !item.trashed_at}
      />
      {item.kind === "wifi" && !item.trashed_at && <WifiQr key={item.id} id={item.id} />}
      {!item.trashed_at && <Attachments key={item.id} item={item} writable={!readOnly} />}
      <footer className="text-xs text-muted-foreground">
        <Trans>
          Created {created} · Modified {modified}
        </Trans>
      </footer>
    </Page>
  );
}

/** Title (wide layouts; phones show it in the navigation bar), kind, vault and tags. */
function ItemHeading({ item }: { item: ItemDetail }) {
  const { i18n } = useLingui();
  return (
    <div className="min-w-0 flex-1 basis-48">
      <h1 className="max-md:hidden text-xl font-semibold break-words">{item.title}</h1>
      <p className="flex items-center gap-2 text-sm text-muted-foreground">
        {i18n._(KINDS[item.kind].label)}
        <VaultBadge id={item.vault_id} />
      </p>
      {item.tags.length > 0 && (
        <div className="mt-2 flex flex-wrap gap-1">
          {item.tags.map((tag) => (
            <Badge key={tag} variant="secondary">
              {tag}
            </Badge>
          ))}
        </div>
      )}
    </div>
  );
}

/** `trashed`: when the item went to trash, formatted; empty for a live item. */
function ItemNotices({ readOnly, trashed }: { readOnly: boolean; trashed: string | null }) {
  return (
    <>
      {readOnly && (
        <p className="rounded-md border bg-muted/40 px-3 py-2 text-sm">
          <Trans>
            Read only: you are a viewer in this vault. Owners of the vault can make you an editor.
          </Trans>
        </p>
      )}
      {trashed && (
        <p
          role="status"
          className="rounded-md border border-destructive/30 bg-destructive/5 px-3 py-2 text-sm"
        >
          <Trans>In trash since {trashed}. Items in trash are deleted after 30 days.</Trans>
        </p>
      )}
    </>
  );
}
