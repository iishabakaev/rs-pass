import { createFormHookContexts, useStore } from "@tanstack/react-form";

export const { fieldContext, formContext, useFieldContext, useFormContext } =
  createFormHookContexts();

/** The field's error is shown once it lost focus or the form was submitted, never while the
 * first value is being typed. */
export function useFieldInvalid(): boolean {
  const field = useFieldContext<unknown>();
  const submitted = useStore(field.form.store, (s) => s.submissionAttempts > 0);
  const { isBlurred, isValid } = field.state.meta;
  return (isBlurred || submitted) && !isValid;
}
