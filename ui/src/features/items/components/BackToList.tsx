import { Trans } from "@lingui/react/macro";
import { Link } from "@tanstack/react-router";
import { ChevronLeftIcon } from "lucide-react";
import { buttonVariants } from "@/components/ui/button";
import type { ItemsSearch } from "../types/search";

/** Narrow windows: the item screen replaces the list; Back sits at the start of the top bar. */
export function BackToList({ search }: { search: ItemsSearch }) {
  return (
    <Link to="/items" search={search} className={buttonVariants({ variant: "ghost" })}>
      <ChevronLeftIcon />
      <Trans>Back</Trans>
    </Link>
  );
}
