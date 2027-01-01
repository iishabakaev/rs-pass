import { Trans, useLingui } from "@lingui/react/macro";
import { Link } from "@tanstack/react-router";
import { cn } from "cn";
import { ChevronRightIcon, CircleCheckIcon, CircleIcon, XIcon } from "lucide-react";
import type { ReactElement } from "react";
import { IconButton } from "@/components/IconButton";
import { Section } from "@/components/Section";
import { Button } from "@/components/ui/button";
import { backend } from "@/lib/backend";
import { toastError } from "@/lib/backend-errors";
import { type StepId, useSetupSteps } from "../api/checklist";
import { useChecklistDismissed } from "../stores/dismissed";

/** Each step's title and what its row does: a link (`render`) or an action (`onClick`). */
type StepAction = { title: string } & (
  | { render: ReactElement; onClick?: never }
  | { onClick: () => void; render?: never }
);

function useStepActions(): Record<StepId, StepAction> {
  const { t } = useLingui();
  return {
    import: { title: t`Import your passwords`, render: <Link to="/transfer" /> },
    extension: {
      title: t`Install the browser extension`,
      render: <Link to="/settings" search={{ section: "extension" }} />,
    },
    autofill: {
      title: t`Turn on autofill`,
      onClick: () => void backend.autofillOpenSettings().catch(toastError),
    },
    biometric: {
      title: t`Unlock with biometrics`,
      render: <Link to="/settings" search={{ section: "security" }} />,
    },
  };
}

const ROW = "flex w-full items-center gap-2 rounded-none px-3 py-2 text-left";

/** First-run card above All items: what is left to set up on this device. Hidden once
 * everything is done or dismissed. A step to do is one row that performs it. */
export function SetupChecklist() {
  const { t } = useLingui();
  const steps = useSetupSteps();
  const actions = useStepActions();
  const { dismissed, dismiss } = useChecklistDismissed();
  if (dismissed || !steps || steps.every((s) => s.done)) return null;
  const left = steps.filter((s) => !s.done).length;
  return (
    <div className="mb-2">
      <Section
        id="setup-checklist"
        title={<Trans>Get started: {left} left</Trans>}
        action={
          <IconButton
            variant="ghost"
            size="icon-sm"
            label={t`Dismiss setup checklist`}
            onClick={dismiss}
          >
            <XIcon />
          </IconButton>
        }
        as="ul"
      >
        {steps.map(({ id, done }) => (
          <ChecklistStep key={id} action={actions[id]} done={done} />
        ))}
      </Section>
    </div>
  );
}

function ChecklistStep({ action, done }: { action: StepAction; done: boolean }) {
  const { t } = useLingui();
  const { title, render, onClick } = action;
  return (
    <li>
      {done ? (
        <div className={cn(ROW, "text-muted-foreground max-md:min-h-11")}>
          <CircleCheckIcon aria-hidden className="size-4 shrink-0 text-success" />
          <span className="min-w-0 flex-1 truncate">
            {title}
            <span className="sr-only">{t`(done)`}</span>
          </span>
        </div>
      ) : (
        <Button
          variant="ghost"
          className={cn(ROW, "h-auto justify-start font-normal")}
          nativeButton={!render}
          render={render}
          onClick={onClick}
        >
          <CircleIcon aria-hidden className="text-muted-foreground" />
          <span className="min-w-0 flex-1 truncate">{title}</span>
          <ChevronRightIcon aria-hidden className="text-muted-foreground" />
        </Button>
      )}
    </li>
  );
}
