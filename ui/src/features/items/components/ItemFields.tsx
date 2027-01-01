import { Trans, useLingui } from "@lingui/react/macro";
import { lazy, type ReactNode, Suspense } from "react";
import { Section } from "@/components/Section";
import { type CustomField, customFieldRef, type ItemDetail } from "@/lib/backend";
import { useClipboard } from "@/lib/clipboard";
import { useKindFieldRows } from "../hooks/useKindFieldRows";
import { DeletePasskeyButton } from "./DeletePasskeyButton";
import { FieldRow } from "./FieldRow";
import { SecretFieldRow } from "./SecretFieldRow";

// Markdown (react-markdown, remark-gfm) loads with the first note opened, not with every item.
const NoteMarkdown = lazy(() =>
  import("./NoteMarkdown").then((m) => ({ default: m.NoteMarkdown })),
);

interface ItemFieldsProps {
  item: ItemDetail;
  renderTotp?: (item: ItemDetail, editable: boolean) => ReactNode;
  renderCustomHotp?: (field: CustomField, editable: boolean) => ReactNode;
  /** A live item in a writable vault: passkey deletion and OTP consumption are allowed. */
  editable?: boolean;
}

export function ItemFields({
  item,
  renderTotp,
  renderCustomHotp,
  editable = false,
}: ItemFieldsProps) {
  const rows = useKindFieldRows(item, renderTotp, editable);
  return (
    <div className="flex flex-col gap-5">
      {rows.length > 0 && <Section as="dl">{rows}</Section>}
      <CustomFieldSections item={item} renderCustomHotp={renderCustomHotp} editable={editable} />
      {item.passkeys.length > 0 && <PasskeysSection item={item} editable={editable} />}
      {item.notes && <NotesSection item={item} notes={item.notes} />}
    </div>
  );
}

/** One section per custom-field section name; unnamed ones under "Custom fields". */
function CustomFieldSections({ item, renderCustomHotp, editable = false }: ItemFieldsProps) {
  const { t } = useLingui();
  const { copyValue } = useClipboard();
  const sections = new Map<string, CustomField[]>();
  for (const c of item.custom)
    sections.set(c.section ?? "", [...(sections.get(c.section ?? "") ?? []), c]);
  return [...sections].map(([section, fields]) => (
    <Section key={section} title={section || t`Custom fields`} as="dl">
      {fields.map((c) =>
        c.hotp && renderCustomHotp ? (
          <FieldRow key={c.id} label={c.label}>
            {renderCustomHotp(c, editable)}
          </FieldRow>
        ) : c.value === null ? (
          <SecretFieldRow
            key={c.id}
            itemId={item.id}
            field={customFieldRef(c.id)}
            label={c.label}
          />
        ) : (
          <FieldRow key={c.id} label={c.label} onCopy={() => copyValue(c.value ?? "")}>
            {c.value}
          </FieldRow>
        ),
      )}
    </Section>
  ));
}

/** Site, account (display name first when it differs), created; delete when `editable`. */
function PasskeysSection({ item, editable }: { item: ItemDetail; editable: boolean }) {
  const { t, i18n } = useLingui();
  return (
    <Section title={t`Passkeys`} as="dl">
      {item.passkeys.map((p) => {
        const created = i18n.date(p.created, { dateStyle: "medium" });
        const shown = p.user_display_name?.trim();
        const named = shown && shown !== p.user_name ? shown : null;
        return (
          <FieldRow
            key={p.credential_id}
            label={p.rp_id}
            actions={editable && <DeletePasskeyButton itemId={item.id} passkey={p} />}
          >
            {named ? `${named} (${p.user_name})` : p.user_name}{" "}
            <span className="text-xs text-muted-foreground">
              <Trans>created {created}</Trans>
              {!p.discoverable && (
                <>
                  {" · "}
                  <Trans>needs the username first</Trans>
                </>
              )}
            </span>
          </FieldRow>
        );
      })}
    </Section>
  );
}

/** A note renders its body as Markdown; other kinds show notes as typed. */
function NotesSection({ item, notes }: { item: ItemDetail; notes: string }) {
  const { t } = useLingui();
  return (
    <Section title={item.kind === "note" ? undefined : t`Notes`}>
      {item.kind === "note" ? (
        <Suspense fallback={<PlainNotes notes={notes} />}>
          <NoteMarkdown itemId={item.id} body={notes} />
        </Suspense>
      ) : (
        <PlainNotes notes={notes} />
      )}
    </Section>
  );
}

/** Notes as typed; also a note while its Markdown view loads. */
function PlainNotes({ notes }: { notes: string }) {
  return <div className="px-4 py-3 text-sm whitespace-pre-wrap">{notes}</div>;
}
