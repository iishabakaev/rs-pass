import { cn } from "cn";
import type { ComponentProps } from "react";

type PageProps = ComponentProps<"div"> & {
  /** `article` for one record (an item). */
  as?: "div" | "article";
};

/** Body of a screen: one width, gutter and spacing for every route. Wider layouts (two-column
 * Settings) extend `max-w-*` through `className`. */
export function Page({ as: Tag = "div", className, ...props }: PageProps) {
  return (
    <Tag
      className={cn("mx-auto flex w-full max-w-2xl flex-col gap-6 p-4 md:p-6", className)}
      {...props}
    />
  );
}
