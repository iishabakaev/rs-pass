import { useCallback, useLayoutEffect, useRef, useState } from "react";
import { backend } from "@/lib/backend";
import { useGeneratorOptions } from "../stores/options";
import { useGeneratorDefaults } from "./useGeneratorDefaults";

/** Only the live request can populate the output and enable actions. */
export function useGeneratedValue() {
  const options = useGeneratorOptions();
  const { validated, flush } = useGeneratorDefaults(options);
  const output = useRef<HTMLOutputElement>(null);
  const value = useRef("");
  const generation = useRef(0);
  const [applying, setApplying] = useState(false);
  const [entropyBits, setEntropyBits] = useState<number>();
  const [error, setError] = useState<unknown>(null);
  const [round, setRound] = useState(0);

  useLayoutEffect(() => {
    const request = generation.current;
    const node = output.current;
    setEntropyBits(undefined);
    setError(null);
    setApplying(false);
    const { mode, password, passphrase } = options;
    const next =
      mode === "password"
        ? backend.generatorPassword(password)
        : backend.generatorPassphrase(passphrase);
    next.then(
      (generated) => {
        if (request !== generation.current || !generated.value) return;
        value.current = generated.value;
        if (node) node.textContent = generated.value;
        setEntropyBits(generated.entropy_bits);
        validated();
      },
      (e: unknown) => request === generation.current && setError(e),
    );
    return () => {
      generation.current++;
      value.current = "";
      if (node) node.textContent = "";
    };
  }, [options, round, validated]);

  const read = useCallback(() => value.current, []);
  const apply = async (onUse: (value: string) => void) => {
    if (!value.current || applying) return;
    const request = generation.current;
    setApplying(true);
    await flush();
    if (request !== generation.current) return;
    setApplying(false);
    onUse(value.current);
  };

  return {
    output,
    read,
    apply,
    flush,
    ready: entropyBits !== undefined && !applying,
    entropyBits,
    error,
    regenerate: () => setRound((r) => r + 1),
  };
}
