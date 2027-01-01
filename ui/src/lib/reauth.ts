import { create } from "zustand";

interface ReauthState {
  open: boolean;
  request: () => void;
  close: () => void;
}

/** Opened when Rust answers `reauth_required` (secret-access limit); the dialog lives in the vault feature. */
export const useReauth = create<ReauthState>()((set) => ({
  open: false,
  request: () => set({ open: true }),
  close: () => set({ open: false }),
}));
