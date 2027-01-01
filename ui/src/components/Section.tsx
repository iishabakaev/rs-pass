import { cn } from "cn";
import type { ReactNode } from "react";

interface SectionProps {
  title?: ReactNode;
  description?: ReactNode;
  /** Beside the title, end-aligned (a ghost button: Clear, Dismiss). */
  action?: ReactNode;
  /** Heading id; also names the section, which makes it a landmark region. */
  id?: string;
  level?: 2 | 3;
  /** The bordered body: `ul` and `dl` for rows, `div` for anything else. */
  as?: "div" | "ul" | "dl";
  /** Body classes. */
  className?: string;
  children: ReactNode;
}

/** A group inside a page: heading and description above a bordered body whose rows are divided.
 * Free content goes in one `SectionContent`. `Card` is for a card that is the whole page (first
 * run, unlock). */
export function Section({
  title,
  description,
  action,
  id,
  level = 2,
  as: Body = "div",
  className,
  children,
}: SectionProps) {
  const Heading = `h${level}` as const;
  return (
    <section data-slot="section" aria-labelledby={id} className="flex flex-col gap-2">
      {(title || action) && (
        <div className="flex items-center gap-2 px-1">
          <div className="min-w-0 flex-1">
            {title && (
              <Heading id={id} className="text-sm font-medium">
                {title}
              </Heading>
            )}
            {description && <p className="text-sm text-muted-foreground">{description}</p>}
          </div>
          {action}
        </div>
      )}
      <Body
        className={cn(
          "divide-y overflow-hidden rounded-xl border bg-card text-sm text-card-foreground",
          className,
        )}
      >
        {children}
      </Body>
    </section>
  );
}
