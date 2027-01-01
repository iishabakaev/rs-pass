import type { MessageDescriptor } from "@lingui/core";
import { msg } from "@lingui/core/macro";

/** Names of the strength scores 0–4 (zxcvbn). */
export const STRENGTH_LABELS: readonly MessageDescriptor[] = [
  msg`Very weak`,
  msg`Weak`,
  msg`Fair`,
  msg`Strong`,
  msg`Very strong`,
];
