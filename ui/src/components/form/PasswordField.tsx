import { type ComponentProps, type ReactNode, useState } from "react";
import { RevealToggle } from "@/components/RevealToggle";
import { Field, FieldDescription, FieldError, FieldLabel } from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import { Textarea } from "@/components/ui/textarea";
import { useFieldContext, useFieldInvalid } from "./form-context";

interface PasswordFieldProps
  extends Omit<ComponentProps<typeof Input>, "value" | "onChange" | "onBlur" | "type"> {
  label: ReactNode;
  description?: ReactNode;
  addon?: ReactNode;
  multiline?: boolean;
}

/** Secret input: masked by default, never autocompleted or spellchecked. */
export function PasswordField({
  label,
  description,
  addon,
  multiline,
  ...input
}: PasswordFieldProps) {
  const field = useFieldContext<string>();
  const [visible, setVisible] = useState(false);
  const invalid = useFieldInvalid();
  const common = {
    id: field.name,
    name: field.name,
    value: field.state.value ?? "",
    onBlur: () => {
      setVisible(false);
      field.handleBlur();
    },
    "aria-invalid": invalid,
    autoComplete: "off",
    spellCheck: false,
    className: "font-mono",
  };

  return (
    <Field data-invalid={invalid}>
      <FieldLabel htmlFor={field.name}>{label}</FieldLabel>
      <div className="flex items-start gap-2">
        {multiline && visible ? (
          <Textarea {...common} rows={4} onChange={(e) => field.handleChange(e.target.value)} />
        ) : (
          <Input
            {...common}
            {...input}
            type={visible ? "text" : "password"}
            onChange={(e) => field.handleChange(e.target.value)}
          />
        )}
        <RevealToggle visible={visible} onToggle={() => setVisible((v) => !v)} />
        {addon}
      </div>
      {description && <FieldDescription>{description}</FieldDescription>}
      {invalid && <FieldError errors={field.state.meta.errors} />}
    </Field>
  );
}
