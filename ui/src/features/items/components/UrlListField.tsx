import { Trans, useLingui } from "@lingui/react/macro";
import { ArrowUpToLineIcon, PlusIcon, TriangleAlertIcon, XIcon } from "lucide-react";
import { useId } from "react";
import { IconButton } from "@/components/IconButton";
import { OptionSelect } from "@/components/OptionSelect";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import type { UrlRow } from "@/lib/url-rules";
import { useUrlRows } from "../hooks/useUrlRows";

type UrlRows = ReturnType<typeof useUrlRows>;

interface UrlListFieldProps {
  label: string;
  urls: string | undefined;
  rules: string | undefined;
  onChange: (next: { urls: string; url_rules: string }) => void;
}

/** Login websites: one row per URL with its match rule; the first is the primary one. */
export function UrlListField({ label, urls, rules, onChange }: UrlListFieldProps) {
  const id = useId();
  const list = useUrlRows(urls, rules, onChange);

  return (
    <fieldset className="flex flex-col gap-2">
      <legend className="mb-2 text-sm font-medium">{label}</legend>
      <ul className="flex flex-col gap-2">
        {list.rows.map((row, i) => (
          <WebsiteRow key={list.keys.current[i]} listId={id} index={i} row={row} list={list} />
        ))}
      </ul>
      <Button variant="outline" size="sm" className="self-start" onClick={list.add}>
        <PlusIcon />
        <Trans>Add website</Trans>
      </Button>
    </fieldset>
  );
}

interface WebsiteRowProps {
  listId: string;
  index: number;
  row: UrlRow;
  list: Pick<UrlRows, "fallback" | "options" | "update" | "remove" | "makePrimary">;
}

function WebsiteRow({ listId: id, index: i, row, list }: WebsiteRowProps) {
  const { t } = useLingui();
  const n = i + 1;
  return (
    <li className="flex flex-col gap-1">
      {/* Phones: the rule and the buttons go under the address. */}
      <div className="flex flex-wrap items-center gap-1">
        <Input
          className="min-w-0 flex-1 max-md:basis-full"
          inputMode="url"
          autoComplete="off"
          spellCheck={false}
          placeholder="https://example.com"
          aria-label={i === 0 ? t`Website ${n} (primary)` : t`Website ${n}`}
          value={row.url}
          onChange={(e) => list.update(i, { url: e.target.value })}
        />
        <UrlRuleSelect
          ruleLabel={`${id}-rule-${i}`}
          n={n}
          value={row.rule || list.fallback}
          options={list.options}
          onChange={(rule) => list.update(i, { rule })}
        />
        {i > 0 && (
          <IconButton
            variant="ghost"
            size="icon"
            label={t`Make website ${n} primary`}
            onClick={() => list.makePrimary(i)}
          >
            <ArrowUpToLineIcon />
          </IconButton>
        )}
        <IconButton
          variant="ghost"
          size="icon"
          label={t`Remove website ${n}`}
          onClick={() => list.remove(i)}
        >
          <XIcon />
        </IconButton>
      </div>
      <UrlRuleHint rule={row.rule} />
    </li>
  );
}

interface UrlRuleSelectProps {
  ruleLabel: string;
  n: number;
  value: UrlRows["fallback"];
  options: UrlRows["options"];
  onChange: (rule: UrlRows["fallback"]) => void;
}

function UrlRuleSelect({ ruleLabel, n, value, options, onChange }: UrlRuleSelectProps) {
  return (
    <>
      <span id={ruleLabel} className="sr-only">
        <Trans>Match rule of website {n}</Trans>
      </span>
      <div className="w-48 max-md:min-w-0 max-md:flex-1">
        <OptionSelect labelledBy={ruleLabel} value={value} options={options} onChange={onChange} />
      </div>
    </>
  );
}

function UrlRuleHint({ rule }: { rule: UrlRow["rule"] }) {
  if (rule === "regex")
    return (
      <p className="flex items-start gap-1 text-xs text-muted-foreground">
        <TriangleAlertIcon aria-hidden className="mt-0.5 size-3.5 shrink-0" />
        <Trans>
          Advanced: the whole page address must match this pattern. A loose pattern can fill this
          login on other sites.
        </Trans>
      </p>
    );
  if (rule === "never")
    return (
      <p className="text-xs text-muted-foreground">
        <Trans>Kept on the login, never suggested or filled.</Trans>
      </p>
    );
  return null;
}
