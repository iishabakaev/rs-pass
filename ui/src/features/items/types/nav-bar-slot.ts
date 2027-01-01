import type { ReactNode } from "react";

/** Narrow layout: hands a back button, title or actions to the phone top bar. Composed in routes. */
export type NavBarSlot = (content: {
  start?: ReactNode;
  title?: string;
  end?: ReactNode;
}) => ReactNode;
