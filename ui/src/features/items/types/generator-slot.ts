import type { ReactNode } from "react";

/** Renders a generator control that calls `apply` with the chosen value. Composed in routes. */
export type GeneratorSlot = (apply: (value: string) => void) => ReactNode;
