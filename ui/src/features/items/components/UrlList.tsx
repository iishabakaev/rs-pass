import { useLingui } from "@lingui/react/macro";
import { ExternalLinkIcon } from "lucide-react";
import { IconButton } from "@/components/IconButton";
import { Badge } from "@/components/ui/badge";
import { isUrlRule, URL_RULE_LABELS } from "@/lib/url-rules";
import { openItemUrl } from "../api/items";

interface UrlListProps {
  itemId: string;
  urls: string[];
  /** Parallel to `urls` (`UrlRule::name`). */
  rules: string[];
}

/** Item view: each website with its match rule and a link to open it (web addresses only). */
export function UrlList({ itemId, urls, rules }: UrlListProps) {
  const { t, i18n } = useLingui();
  // The same address twice is allowed: key = address + its occurrence.
  const seen = new Map<string, number>();
  const keys = urls.map((url) => {
    const n = (seen.get(url) ?? 0) + 1;
    seen.set(url, n);
    return `${url}#${n}`;
  });
  return (
    <ul aria-label={t`Websites`} className="flex flex-col gap-1">
      {urls.map((url, i) => {
        const rule = rules[i];
        const n = i + 1;
        const web = rule !== "regex" && /^(https?:\/\/)?[^\s/:]+\.[^\s/]+/i.test(url);
        return (
          // The rule and the open button stay beside the address; a long one wraps in its column.
          <li key={keys[i]} className="flex items-center gap-2">
            <span className="min-w-0 flex-1 break-all">{url}</span>
            {isUrlRule(rule) && (
              <Badge variant="secondary" className="shrink-0 font-sans">
                {i18n._(URL_RULE_LABELS[rule])}
              </Badge>
            )}
            {web && (
              <IconButton
                variant="ghost"
                size="icon-sm"
                label={t`Open website ${n}`}
                onClick={() => void openItemUrl(itemId, { url: i })}
              >
                <ExternalLinkIcon />
              </IconButton>
            )}
          </li>
        );
      })}
    </ul>
  );
}
