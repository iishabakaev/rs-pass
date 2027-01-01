import { spawnSync } from "node:child_process";
import {
  mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, symlinkSync, writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";

export function sandbox(t) {
  const root = realpathSync(mkdtempSync(join(tmpdir(), "rs-pass-e2e-test-")));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const bin = join(root, "bin");
  const cwd = join(root, "project");
  mkdirSync(bin);
  mkdirSync(cwd);
  const file = (path, text = "", mode = 0o644) => {
    mkdirSync(dirname(path), { recursive: true });
    writeFileSync(path, text, { mode });
  };
  const stub = (name, body) => file(join(bin, name), "#!/bin/bash\nset -e\n" + body, 0o755);
  // No fallback to the host PATH, user profiles, Xcode or mobile SDKs.
  symlinkSync("/bin/bash", join(bin, "bash"));
  const run = (program, args, extra = {}) => {
    const env = { HOME: root, TMPDIR: root, PATH: bin, MISE_PROJECT_ROOT: cwd,
      DEVELOPER_DIR: root, LOG: join(root, "log"), ...extra };
    writeFileSync(env.LOG, "");
    const result = spawnSync(program, args, { cwd, env, encoding: "utf8", timeout: 10000 });
    if (result.error) throw result.error;
    return { status: result.status, stderr: result.stderr,
      log: readFileSync(env.LOG, "utf8").split("\n").filter(Boolean) };
  };
  return { root, bin, cwd, file, stub, run };
}
