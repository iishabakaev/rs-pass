import { useLingui } from "@lingui/react/macro";
import { useMemo, useState } from "react";
import type { AuditEntry, ReaderKind } from "@/lib/backend";
import { useAccessLog } from "../api/service";

export type Period = "day" | "week" | "month";
export type ReaderFilter = "all" | ReaderKind;

const PERIOD_MS: Record<Period, number> = {
  day: 24 * 3_600_000,
  week: 7 * 24 * 3_600_000,
  month: 30 * 24 * 3_600_000,
};

/** Rows of the period, filtered by reader kind and a search over reader, IP and titles. */
export function useAccessLogView(vault: string) {
  const { t } = useLingui();
  const [period, setPeriod] = useState<Period>("week");
  const [reader, setReader] = useState<ReaderFilter>("all");
  const [search, setSearch] = useState("");
  // Fixed per period choice, so the query key stays stable while the dialog is open.
  const since = useMemo(() => new Date(Date.now() - PERIOD_MS[period]).toISOString(), [period]);
  const log = useAccessLog(vault, since);
  const readerName = (e: AuditEntry): string => {
    const name = e.reader.name ?? "";
    switch (e.reader.kind) {
      case "you":
        return t`You`;
      case "service":
        return t`Service account ${name}`;
      case "member":
        return t`Member ${name}`;
      default:
        return t`Unknown member`;
    }
  };
  const needle = search.trim().toLowerCase();
  const rows = (log.data ?? [])
    .filter((e) => reader === "all" || e.reader.kind === reader)
    .filter(
      (e) =>
        !needle ||
        [readerName(e), e.ip, ...e.items.map((i) => i.title ?? "")].some((s) =>
          s.toLowerCase().includes(needle),
        ),
    )
    .reverse();
  return { period, setPeriod, reader, setReader, search, setSearch, since, log, rows, readerName };
}

export type AccessLogView = ReturnType<typeof useAccessLogView>;
