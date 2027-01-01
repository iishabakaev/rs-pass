import { create } from "zustand";

/** Open state of the "New item" menu, so other controls (empty list, shortcut) can open it. */
export const useNewItemMenu = create<{ open: boolean; setOpen: (open: boolean) => void }>(
  (set) => ({ open: false, setOpen: (open) => set({ open }) }),
);
