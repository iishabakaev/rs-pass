import type { ReactNode } from "react";
import { create } from "zustand";

/** Phone top bar content of the open screen; an unset slot keeps the tab default. */
export interface NavBarContent {
  start?: ReactNode;
  title?: string;
  end?: ReactNode;
}

export const useNavBarStore = create<NavBarContent>(() => ({}));
