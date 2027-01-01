import { Trans, useLingui } from "@lingui/react/macro";
import type { AuditEntry } from "@/lib/backend";

interface Props {
  rows: AuditEntry[];
  readerName: (e: AuditEntry) => string;
}

export function AccessLogTable({ rows, readerName }: Props) {
  const { t, i18n } = useLingui();
  if (rows.length === 0) {
    return (
      <p className="text-sm text-muted-foreground">
        <Trans>No reads in this period.</Trans>
      </p>
    );
  }
  return (
    <div className="overflow-x-auto rounded-lg border">
      <table className="w-full text-left text-sm">
        <caption className="sr-only">{t`Reads of this vault`}</caption>
        <thead className="bg-muted/50 text-xs text-muted-foreground">
          <tr>
            <th scope="col" className="px-3 py-2 font-medium">
              <Trans>Time</Trans>
            </th>
            <th scope="col" className="px-3 py-2 font-medium">
              <Trans>Reader</Trans>
            </th>
            <th scope="col" className="px-3 py-2 font-medium">
              <Trans>IP address</Trans>
            </th>
            <th scope="col" className="px-3 py-2 font-medium">
              <Trans>Items</Trans>
            </th>
          </tr>
        </thead>
        <tbody className="divide-y">
          {rows.map((e) => (
            <tr key={`${e.at}-${e.device}-${e.ip}`} className="align-top">
              <td className="px-3 py-2 whitespace-nowrap tabular-nums">
                {i18n.date(e.at, { dateStyle: "short", timeStyle: "medium" })}
              </td>
              <td className="px-3 py-2">
                {readerName(e)}
                <span className="block font-mono text-xs text-muted-foreground">{e.device}</span>
              </td>
              <td className="px-3 py-2 font-mono text-xs">{e.ip}</td>
              <td className="px-3 py-2">
                {e.items.map((i) => i.title ?? t`Deleted item`).join(", ")}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
