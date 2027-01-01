import type { ComponentProps } from "react";
import { Button } from "@/components/ui/button";
import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip";

interface IconButtonProps extends Omit<ComponentProps<typeof Button>, "aria-label"> {
  /** Accessible name, also shown as the tooltip on hover and keyboard focus. */
  label: string;
  side?: "top" | "right" | "bottom" | "left";
}

/** Button showing only an icon. Works as the `render` of dialog and menu triggers too. */
export function IconButton({ label, side, children, ...button }: IconButtonProps) {
  return (
    <Tooltip>
      <TooltipTrigger render={<Button size="icon" aria-label={label} {...button} />}>
        {children}
      </TooltipTrigger>
      <TooltipContent side={side}>{label}</TooltipContent>
    </Tooltip>
  );
}
