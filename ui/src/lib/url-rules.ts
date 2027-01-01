import type { MessageDescriptor } from "@lingui/core";
import { msg } from "@lingui/core/macro";

/** `UrlRule::name` in Rust; order of the picker. */
export const URL_RULES = ["domain", "host", "starts-with", "exact", "regex", "never"] as const;
type UrlRuleName = (typeof URL_RULES)[number];

export const URL_RULE_LABELS: Record<UrlRuleName, MessageDescriptor> = {
  domain: msg`Base domain`,
  host: msg`Host`,
  "starts-with": msg`Starts with`,
  exact: msg`Exact URL`,
  regex: msg`Regular expression`,
  never: msg`Never`,
};

export const isUrlRule = (v: string | undefined): v is UrlRuleName =>
  URL_RULES.includes(v as UrlRuleName);

/** One website of a login; `rule` empty = the vault's default (set by the app). */
export interface UrlRow {
  url: string;
  rule: UrlRuleName | "";
}

/** Form keeps `fields.urls` and `fields.url_rules` as parallel newline lists. */
export function readUrlRows(urls: string | undefined, rules: string | undefined): UrlRow[] {
  if (!urls) return [];
  const names = (rules ?? "").split("\n");
  return urls.split("\n").map((url, i) => {
    const rule = names[i];
    return { url, rule: isUrlRule(rule) ? rule : "" };
  });
}

export function writeUrlRows(rows: UrlRow[]): { urls: string; url_rules: string } {
  return {
    urls: rows.map((r) => r.url).join("\n"),
    url_rules: rows.map((r) => r.rule).join("\n"),
  };
}
