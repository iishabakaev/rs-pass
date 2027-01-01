import { Trans, useLingui } from "@lingui/react/macro";
import { Button } from "@/components/ui/button";
import type { ItemDetail } from "@/lib/backend";
import { toastError } from "@/lib/backend-errors";
import { type AttachmentAction, useAttachmentAction } from "../api/items";

export function Attachments({
  item,
  writable,
}: {
  item: Pick<ItemDetail, "attachments" | "id" | "kind">;
  writable: boolean;
}) {
  const { t, i18n } = useLingui();
  const files = Object.entries(item.attachments ?? {});
  const action = useAttachmentAction(item.id);
  if (!writable && !files.length) return null;
  const size = new Intl.NumberFormat(i18n.locale, {
    style: "unit",
    unit: "byte",
    unitDisplay: "short",
  });
  const run = async (...args: AttachmentAction) => {
    const result = await action.run(...args);
    if (!result.ok) toastError(result.error);
  };
  return (
    <section className="space-y-2" aria-label={t`Attachments`}>
      <h2 className="text-sm font-semibold">
        <Trans>Attachments</Trans>
      </h2>
      {files.length > 0 && (
        <ul className="divide-y">
          {files.map(([name, bytes]) => (
            <li key={name} className="flex flex-wrap items-center gap-2 py-2">
              <span className="min-w-0 grow break-all">{name}</span>
              <span className="text-xs text-muted-foreground">{size.format(bytes)}</span>
              <Button
                variant="outline"
                size="sm"
                disabled={action.pending}
                aria-label={t`Save ${name}`}
                onClick={() => run("save", name)}
              >
                <Trans>Save file</Trans>
              </Button>
              {writable && (
                <Button
                  variant="ghost"
                  size="sm"
                  disabled={action.pending}
                  aria-label={t`Remove ${name}`}
                  onClick={() => run("remove", name)}
                >
                  <Trans>Remove</Trans>
                </Button>
              )}
            </li>
          ))}
        </ul>
      )}
      {writable && (
        <Button variant="outline" size="sm" disabled={action.pending} onClick={() => run("add")}>
          {item.kind === "id_document" ? <Trans>Attach scan</Trans> : <Trans>Attach file</Trans>}
        </Button>
      )}
    </section>
  );
}
