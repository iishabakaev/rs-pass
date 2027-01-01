import { create } from "zustand";
import type { ImportFile } from "@/lib/backend";

interface DroppedState {
  /** File dropped on the window, waiting for the import panel (path stays in Rust). */
  file: ImportFile | null;
  /** Files are being dragged over the window. */
  dragging: boolean;
  setDragging: (dragging: boolean) => void;
  drop: (file: ImportFile) => void;
  take: () => ImportFile | null;
}

export const useDroppedFile = create<DroppedState>()((set, get) => ({
  file: null,
  dragging: false,
  setDragging: (dragging) => set({ dragging }),
  drop: (file) => set({ file, dragging: false }),
  take: () => {
    const { file } = get();
    set({ file: null });
    return file;
  },
}));
