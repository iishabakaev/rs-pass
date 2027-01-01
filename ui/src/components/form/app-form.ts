import { createFormHook } from "@tanstack/react-form";
import { fieldContext, formContext } from "./form-context";
import { PasswordField } from "./PasswordField";
import { SelectField } from "./SelectField";
import { SubmitButton } from "./SubmitButton";
import { TextareaField } from "./TextareaField";
import { TextField } from "./TextField";

export const { useAppForm, withForm } = createFormHook({
  fieldContext,
  formContext,
  fieldComponents: { TextField, TextareaField, PasswordField, SelectField },
  formComponents: { SubmitButton },
});
