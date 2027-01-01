import { create } from "zustand";

const STORAGE_KEY = "rs-pass.setup-checklist-dismissed";

function readStored(): boolean {
  try {
    return localStorage.getItem(STORAGE_KEY) === "1";
  } catch {
    return false;
  }
}

/** This device's choice to hide the setup checklist; no vault data. */
export const useChecklistDismissed = create<{ dismissed: boolean; dismiss: () => void }>()(
  (set) => ({
    dismissed: readStored(),
    dismiss: () => {
      try {
        localStorage.setItem(STORAGE_KEY, "1");
      } catch {
        // Storage unavailable: hidden until reload.
      }
      set({ dismissed: true });
    },
  }),
);
