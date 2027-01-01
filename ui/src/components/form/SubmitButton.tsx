import type { ComponentProps } from "react";
import { Button } from "@/components/ui/button";
import { useFormContext } from "./form-context";

/** Stays enabled while the form is invalid: a click shows the errors not yet shown. */
export function SubmitButton({ disabled, ...props }: ComponentProps<typeof Button>) {
  const form = useFormContext();
  return (
    <form.Subscribe selector={(s) => s.isSubmitting}>
      {(isSubmitting) => <Button type="submit" disabled={disabled || isSubmitting} {...props} />}
    </form.Subscribe>
  );
}
