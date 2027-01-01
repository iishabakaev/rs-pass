import type { ComponentProps, ReactNode } from "react";
import { Field, FieldDescription, FieldError, FieldLabel } from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import { useFieldContext, useFieldInvalid } from "./form-context";

interface TextFieldProps
  extends Omit<ComponentProps<typeof Input>, "value" | "onChange" | "onBlur"> {
  label: ReactNode;
  description?: ReactNode;
  addon?: ReactNode;
}

export function TextField({ label, description, addon, ...input }: TextFieldProps) {
  const field = useFieldContext<string>();
  const invalid = useFieldInvalid();
  return (
    <Field data-invalid={invalid}>
      <FieldLabel htmlFor={field.name}>{label}</FieldLabel>
      <div className="flex gap-2">
        <Input
          id={field.name}
          name={field.name}
          value={field.state.value ?? ""}
          onBlur={field.handleBlur}
          onChange={(e) => field.handleChange(e.target.value)}
          aria-invalid={invalid}
          {...input}
        />
        {addon}
      </div>
      {description && <FieldDescription>{description}</FieldDescription>}
      {invalid && <FieldError errors={field.state.meta.errors} />}
    </Field>
  );
}
