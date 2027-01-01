import { Plural } from "@lingui/react/macro";
import type { ReactNode } from "react";
import type { HealthReport } from "@/lib/backend";

function Tile({ count, label }: { count: number; label: ReactNode }) {
  return (
    <div className="flex flex-col gap-1 rounded-xl border bg-card p-4">
      <span
        className={
          count > 0 ? "text-2xl font-semibold" : "text-2xl font-semibold text-muted-foreground"
        }
      >
        {count}
      </span>
      <span className="text-xs text-muted-foreground">{label}</span>
    </div>
  );
}

export function HealthSummary({ report }: { report: HealthReport }) {
  const weak = report.weak.length;
  const reusedItems = report.reused.reduce((n, group) => n + group.length, 0);
  const old = report.old.length;
  const missing2fa = report.missing_2fa.length;
  const insecure = report.insecure_urls.length;
  const cards = report.expired_cards.length + report.expiring_cards.length;
  return (
    <div className="grid grid-cols-2 gap-3 sm:grid-cols-3">
      <Tile
        count={weak}
        label={<Plural value={weak} one="weak password" other="weak passwords" />}
      />
      <Tile
        count={reusedItems}
        label={<Plural value={reusedItems} one="reused password" other="reused passwords" />}
      />
      <Tile count={old} label={<Plural value={old} one="old password" other="old passwords" />} />
      <Tile
        count={missing2fa}
        label={<Plural value={missing2fa} one="login without 2FA" other="logins without 2FA" />}
      />
      <Tile
        count={insecure}
        label={<Plural value={insecure} one="insecure website" other="insecure websites" />}
      />
      <Tile
        count={cards}
        label={<Plural value={cards} one="card to renew" other="cards to renew" />}
      />
    </div>
  );
}
