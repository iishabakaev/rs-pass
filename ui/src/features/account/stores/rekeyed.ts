import { create } from "zustand";

interface RekeyedState {
  /** A sync reported `rekeyed`: this device must join again with the new Secret Key. */
  rekeyed: boolean;
  setRekeyed: (rekeyed: boolean) => void;
}

export const useRekeyedStore = create<RekeyedState>()((set) => ({
  rekeyed: false,
  setRekeyed: (rekeyed) => set({ rekeyed }),
}));
