import { type ComponentProps, useState } from "react";
import { Input } from "@/components/ui/input";
import { RevealToggle } from "./RevealToggle";

/** Password input outside TanStack Form (`field.PasswordField` inside): masked, Show/Hide toggle,
 * masked again on blur. */
export function PasswordInput({ onBlur, ...input }: Omit<ComponentProps<typeof Input>, "type">) {
  const [visible, setVisible] = useState(false);
  return (
    <div className="flex items-start gap-2">
      <Input
        spellCheck={false}
        className="font-mono"
        {...input}
        type={visible ? "text" : "password"}
        onBlur={(e) => {
          setVisible(false);
          onBlur?.(e);
        }}
      />
      <RevealToggle visible={visible} onToggle={() => setVisible((v) => !v)} />
    </div>
  );
}
