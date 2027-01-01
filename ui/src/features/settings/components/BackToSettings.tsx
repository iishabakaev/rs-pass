import { Trans } from "@lingui/react/macro";
import { Link } from "@tanstack/react-router";
import { ChevronLeftIcon } from "lucide-react";
import { buttonVariants } from "@/components/ui/button";

/** Narrow windows: a section replaces the section list; Back returns to it. */
export function BackToSettings() {
  return (
    <Link to="/settings" className={buttonVariants({ variant: "ghost" })}>
      <ChevronLeftIcon />
      <Trans>Back</Trans>
    </Link>
  );
}
