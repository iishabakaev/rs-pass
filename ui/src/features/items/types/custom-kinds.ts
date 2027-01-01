import type { MessageDescriptor } from "@lingui/core";
import { msg } from "@lingui/core/macro";
import type { CustomFieldKind } from "@/lib/backend";

export const CUSTOM_KIND_LABELS: Record<CustomFieldKind, MessageDescriptor> = {
  text: msg`Text`,
  hidden: msg`Hidden`,
  url: msg`URL`,
  email: msg`Email`,
  phone: msg`Phone`,
  date: msg`Date`,
  totp: msg`One-time password`,
};
