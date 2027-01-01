import type { ComponentProps, ReactNode } from "react";
import { Field, FieldDescription, FieldError, FieldLabel } from "@/components/ui/field";
import { Textarea } from "@/components/ui/textarea";
import { useFieldContext, useFieldInvalid } from "./form-context";

interface TextareaFieldProps
  extends Omit<ComponentProps<typeof Textarea>, "value" | "onChange" | "onBlur"> {
  label: ReactNode;
  description?: ReactNode;
}

export function TextareaField({ label, description, ...textarea }: TextareaFieldProps) {
  const field = useFieldContext<string>();
  const invalid = useFieldInvalid();
  return (
    <Field data-invalid={invalid}>
      <FieldLabel htmlFor={field.name}>{label}</FieldLabel>
      <Textarea
        id={field.name}
        name={field.name}
        value={field.state.value ?? ""}
        onBlur={field.handleBlur}
        onChange={(e) => field.handleChange(e.target.value)}
        aria-invalid={invalid}
        {...textarea}
      />
      {description && <FieldDescription>{description}</FieldDescription>}
      {invalid && <FieldError errors={field.state.meta.errors} />}
    </Field>
  );
}
