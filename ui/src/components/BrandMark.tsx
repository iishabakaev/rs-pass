import { useId } from "react";

/** Product name: not translated. */
const NAME = "rs-pass";

interface BrandMarkProps {
  className?: string;
  /** Hidden from assistive tech: the screen already names the app or the mark only decorates. */
  decorative?: boolean;
}

/** Shield-and-keyhole mark (`assets/brand/glyph.svg`) in the brand gradient of the app icon. */
export function BrandMark({ className, decorative = false }: BrandMarkProps) {
  const gradient = `brand-${useId().replace(/[^\w-]/g, "")}`;
  return (
    <svg
      data-slot="brand-mark"
      viewBox="0 0 100 100"
      className={className}
      role="img"
      aria-label={decorative ? undefined : NAME}
      aria-hidden={decorative || undefined}
    >
      <defs>
        <linearGradient id={gradient} x1="0" y1="0" x2="0" y2="1">
          <stop offset="0" style={{ stopColor: "var(--brand)" }} />
          <stop offset="1" style={{ stopColor: "var(--brand-strong)" }} />
        </linearGradient>
      </defs>
      <path
        transform="translate(2 2) scale(0.96)"
        fill={`url(#${gradient})`}
        fillRule="evenodd"
        d="M50 0C62 7 76 10 92 10V46C92 72 74 90 50 100C26 90 8 72 8 46V10C24 10 38 7 50 0ZM43 57.27A15 15 0 1 1 57 57.27L60.6 73Q61 76 58 76H42Q39 76 39.4 73Z"
      />
    </svg>
  );
}
