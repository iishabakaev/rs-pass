import { create } from "zustand";
import { createJSONStorage, persist } from "zustand/middleware";
import type { PassphraseOptions, PasswordOptions } from "@/lib/backend";

export type GeneratorMode = "password" | "passphrase";

interface GeneratorOptionsState {
  mode: GeneratorMode;
  password: PasswordOptions;
  passphrase: PassphraseOptions;
  setMode: (mode: GeneratorMode) => void;
  setPassword: (patch: Partial<PasswordOptions>) => void;
  setPassphrase: (patch: Partial<PassphraseOptions>) => void;
}

/** Generator preferences only; generated values never enter this store. */
export const useGeneratorOptions = create<GeneratorOptionsState>()(
  persist(
    (set) => ({
      mode: "password",
      password: {
        length: 20,
        lowercase: true,
        uppercase: true,
        digits: true,
        symbols: true,
        avoid_ambiguous: false,
      },
      passphrase: { words: 5, separator: "-", capitalize: false },
      setMode: (mode) => set({ mode }),
      setPassword: (patch) => set((s) => ({ password: { ...s.password, ...patch } })),
      setPassphrase: (patch) => set((s) => ({ passphrase: { ...s.passphrase, ...patch } })),
    }),
    { name: "rs-pass.generator", storage: createJSONStorage(() => localStorage) },
  ),
);
