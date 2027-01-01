import { useState } from "react";

/**
 * Runs a backend call whose arguments or result are secret, keeping both out of
 * TanStack caches. Only `pending` and `error` persist in component state.
 */
type ActionResult<R> = { ok: true; value: R } | { ok: false; error: unknown };

export function useSecretAction<A extends unknown[], R>(action: (...args: A) => Promise<R>) {
  const [pending, setPending] = useState(false);
  const [error, setError] = useState<unknown>(null);

  async function run(...args: A): Promise<ActionResult<R>> {
    setPending(true);
    setError(null);
    try {
      return { ok: true, value: await action(...args) };
    } catch (err) {
      setError(err);
      return { ok: false, error: err };
    } finally {
      setPending(false);
    }
  }

  return { run, pending, error, clearError: () => setError(null) };
}
