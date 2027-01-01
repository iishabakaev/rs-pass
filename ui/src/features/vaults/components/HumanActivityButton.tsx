import { msg } from "@lingui/core/macro";
import { Trans, useLingui } from "@lingui/react/macro";
import { useState } from "react";
import { ErrorText } from "@/components/ErrorText";
import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { useHumanActivity } from "../api/activity-travel";

const actions = {
  created: msg`Created`,
  edited: msg`Edited`,
  trashed: msg`Trashed`,
  restored: msg`Restored`,
  deleted: msg`Deleted`,
  read: msg`Read`,
  copied: msg`Copied`,
  filled: msg`Filled`,
};
const sources = {
  app: msg`App`,
  cli: msg`CLI`,
  browser: msg`Browser extension`,
  mobile_autofill: msg`Mobile autofill`,
};

export function HumanActivityButton({ id, name }: { id: string; name: string }) {
  const [open, setOpen] = useState(false);
  const { i18n } = useLingui();
  const activity = useHumanActivity(id, open);
  return (
    <>
      <Button variant="ghost" size="sm" onClick={() => setOpen(true)}>
        <Trans>Activity</Trans>
      </Button>
      <Dialog open={open} onOpenChange={setOpen}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>
              <Trans>Activity in {name}</Trans>
            </DialogTitle>
            <DialogDescription>
              <Trans>Recent human actions recorded for this vault.</Trans>
            </DialogDescription>
          </DialogHeader>
          <ErrorText error={activity.error} />
          {activity.isLoading && (
            <p role="status">
              <Trans>Loading activity…</Trans>
            </p>
          )}
          {activity.data?.length === 0 && (
            <p>
              <Trans>No activity yet.</Trans>
            </p>
          )}
          {Boolean(activity.data?.length) && (
            <ol className="max-h-[55dvh] divide-y overflow-y-auto text-sm">
              {activity.data?.map((row, i) => {
                const action = actions[row.action as keyof typeof actions];
                const source = sources[row.source as keyof typeof sources];
                return (
                  <li key={`${row.at}/${row.item_id}/${i}`} className="space-y-1 py-2">
                    <div>
                      {action ? i18n._(action) : row.action} ·{" "}
                      {source ? i18n._(source) : row.source}
                    </div>
                    <time dateTime={row.at} className="block text-muted-foreground">
                      {new Date(row.at).toLocaleString(i18n.locale)}
                    </time>
                    <code className="block break-all text-xs">{row.item_id}</code>
                    {row.member && (
                      <div className="text-muted-foreground">
                        <Trans>Member {row.member}</Trans>
                      </div>
                    )}
                    <div className="break-all text-muted-foreground">
                      <Trans>Device {row.device_id}</Trans>
                    </div>
                  </li>
                );
              })}
            </ol>
          )}
        </DialogContent>
      </Dialog>
    </>
  );
}
