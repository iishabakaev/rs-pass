import { Trans, useLingui } from "@lingui/react/macro";
import { WandSparklesIcon } from "lucide-react";
import { useState } from "react";
import { IconButton } from "@/components/IconButton";
import {
  Dialog,
  DialogContent,
  DialogHeader,
  DialogTitle,
  DialogTrigger,
} from "@/components/ui/dialog";
import { GeneratorPanel } from "./GeneratorPanel";

export function GeneratorDialog({ onUse }: { onUse: (value: string) => void }) {
  const { t } = useLingui();
  const [open, setOpen] = useState(false);
  return (
    <Dialog open={open} onOpenChange={setOpen}>
      <DialogTrigger
        render={<IconButton type="button" variant="outline" size="icon" label={t`Generate`} />}
      >
        <WandSparklesIcon />
      </DialogTrigger>
      <DialogContent>
        <DialogHeader>
          <DialogTitle>
            <Trans>Generate password</Trans>
          </DialogTitle>
        </DialogHeader>
        {open && (
          <GeneratorPanel
            onUse={(value) => {
              onUse(value);
              setOpen(false);
            }}
          />
        )}
      </DialogContent>
    </Dialog>
  );
}
