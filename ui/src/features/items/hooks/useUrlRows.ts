import { useLingui } from "@lingui/react/macro";
import { useQuery } from "@tanstack/react-query";
import { useRef } from "react";
import { settingsQuery } from "@/lib/settings";
import {
  isUrlRule,
  readUrlRows,
  URL_RULE_LABELS,
  URL_RULES,
  type UrlRow,
  writeUrlRows,
} from "@/lib/url-rules";

/** Stable keys for rows without identity, kept in step by remove / make primary. */
function useRowKeys(count: number) {
  const keys = useRef<number[]>([]);
  const next = useRef(0);
  while (keys.current.length < count) keys.current.push(next.current++);
  keys.current.length = count;
  return keys;
}

/** Website rows of a login with their match rules, edit actions and rule options. */
export function useUrlRows(
  urls: string | undefined,
  rules: string | undefined,
  onChange: (next: { urls: string; url_rules: string }) => void,
) {
  const { t, i18n } = useLingui();
  const stored = useQuery({ ...settingsQuery, select: (s) => s.default_url_rule }).data;
  const fallback = isUrlRule(stored) ? stored : "domain";
  const listed = readUrlRows(urls, rules);
  // Always one row to type into.
  const rows: UrlRow[] = listed.length ? listed : [{ url: "", rule: fallback }];
  const keys = useRowKeys(rows.length);
  const set = (next: UrlRow[]) => onChange(writeUrlRows(next));
  const update = (i: number, patch: Partial<UrlRow>) =>
    set(rows.map((r, j) => (j === i ? { ...r, ...patch } : r)));
  const remove = (i: number) => {
    keys.current.splice(i, 1);
    set(rows.filter((_, j) => j !== i));
  };
  const makePrimary = (i: number) => {
    keys.current.unshift(...keys.current.splice(i, 1));
    set([rows[i] as UrlRow, ...rows.filter((_, j) => j !== i)]);
  };
  const add = () => set([...rows, { url: "", rule: fallback }]);
  const options = URL_RULES.map((value) => ({
    value,
    label: i18n._(URL_RULE_LABELS[value]),
    hint: value === fallback ? t`(default)` : undefined,
  }));
  return { rows, keys, fallback, options, update, remove, makePrimary, add };
}
