import { Trans, useLingui } from "@lingui/react/macro";
import { useId, useState } from "react";
import { toast } from "sonner";
import { ErrorText } from "@/components/ErrorText";
import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogClose,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
  DialogTrigger,
} from "@/components/ui/dialog";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import { useHotpAuthority, useTransferHotp } from "../api/hotp";

export function HotpAuthority({ itemId, editable }: { itemId: string; editable: boolean }) {
  const { t } = useLingui();
  const { data: authority, error, isFetching } = useHotpAuthority(itemId);
  const transfer = useTransferHotp(itemId);
  const [open, setOpen] = useState(false);
  const [destination, setDestination] = useState<string | null>(null);
  const labelId = useId();

  if (error && !authority) return <ErrorText error={error} />;
  if (!authority) return null;
  const owner = authority.device.name
    ? `${authority.device.name} · ${authority.device.id.slice(0, 8)}`
    : authority.device.id;
  const targets = authority.targets.map(({ id, name }) => ({
    value: id,
    label: name ? `${name} · ${id.slice(0, 8)}` : id,
  }));
  const canTransfer = editable && authority.current && !isFetching && !error && targets.length > 0;
  const selected = canTransfer && targets.some((target) => target.value === destination);

  function changeOpen(next: boolean) {
    setOpen(next);
    if (next) {
      setDestination(null);
      transfer.reset();
    }
  }

  function confirm() {
    if (!destination || !selected || transfer.isPending) return;
    transfer.mutate(destination, {
      onSuccess: () => {
        setOpen(false);
        toast.success(t`Transfer saved. The other device can generate after syncing.`);
      },
    });
  }

  return (
    <section className="flex flex-wrap items-center gap-3 text-sm">
      <p>
        {authority.current ? (
          <Trans>This device holds HOTP authority.</Trans>
        ) : (
          <Trans>This copy cannot generate HOTP codes. The authorized device is {owner}.</Trans>
        )}
      </p>
      <Dialog open={open && canTransfer} onOpenChange={changeOpen}>
        {canTransfer && (
          <DialogTrigger render={<Button type="button" size="sm" variant="outline" />}>
            <Trans>Transfer HOTP authority</Trans>
          </DialogTrigger>
        )}
        <DialogContent>
          <DialogHeader>
            <DialogTitle>
              <Trans>Transfer HOTP authority</Trans>
            </DialogTitle>
            <DialogDescription>
              <Trans>
                This device stops generating immediately. The destination can generate after
                syncing.
              </Trans>
            </DialogDescription>
          </DialogHeader>
          <div className="space-y-2">
            <p id={labelId} className="text-sm font-medium">
              <Trans>Destination device</Trans>
            </p>
            <Select items={targets} value={destination} onValueChange={setDestination}>
              <SelectTrigger
                aria-labelledby={labelId}
                disabled={transfer.isPending}
                className="w-full"
              >
                <SelectValue placeholder={t`Select a device`} />
              </SelectTrigger>
              <SelectContent>
                {targets.map(({ value, label }) => (
                  <SelectItem key={value} value={value}>
                    {label}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
          </div>
          <ErrorText error={transfer.error} />
          <DialogFooter>
            <DialogClose render={<Button type="button" variant="outline" />}>
              <Trans>Cancel</Trans>
            </DialogClose>
            <Button type="button" disabled={!selected || transfer.isPending} onClick={confirm}>
              <Trans>Transfer authority</Trans>
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </section>
  );
}
