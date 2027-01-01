import { cn } from "cn";
import { Fragment } from "react";

/** Six 5-digit groups as two rows of three on every width (as Signal shows them). The spaces
 * between groups keep the text copyable and searchable; the grid does not render them. */
export function SafetyNumber({ value, className }: { value: string; className?: string }) {
  return (
    <div
      className={cn(
        "grid w-fit grid-cols-3 justify-items-center gap-x-4 gap-y-1 font-mono text-2xl font-semibold tabular-nums",
        className,
      )}
    >
      {value.split(" ").map((group, i) => (
        // biome-ignore lint/suspicious/noArrayIndexKey: fixed positions, never reordered
        <Fragment key={i}>
          {i > 0 && " "}
          <span>{group}</span>
        </Fragment>
      ))}
    </div>
  );
}
