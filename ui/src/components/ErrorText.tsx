import { useLingui } from "@lingui/react";
import type { ReactNode } from "react";
import { diagnosticOf, errorMessage } from "@/lib/backend-errors";

/** `message` replaces the generic text of the error's code where the screen knows better. */
export function ErrorText({
  error,
  message,
  id,
}: {
  error: unknown;
  message?: ReactNode;
  id?: string;
}) {
  const { i18n } = useLingui();
  if (!error) return null;
  const diagnostic = diagnosticOf(error);
  return (
    <p id={id} role="alert" className="text-sm text-destructive">
      {message ?? i18n._(errorMessage(error))}
      {diagnostic && (
        <span className="mt-0.5 block font-mono text-xs opacity-80 select-text">{diagnostic}</span>
      )}
    </p>
  );
}
