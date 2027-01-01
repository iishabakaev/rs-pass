import { execFileSync } from "node:child_process";
import { symlinkSync } from "node:fs";
import { join } from "node:path";
import { sandbox } from "../../e2e/tests/sandbox.mjs";

export function packaging(t, commands) {
  const box = sandbox(t);
  for (const command of commands) {
    const path = execFileSync("/usr/bin/which", [command], { encoding: "utf8" }).trim();
    symlinkSync(path, join(box.bin, command));
  }
  return box;
}
