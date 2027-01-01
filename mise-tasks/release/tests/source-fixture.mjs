import { execFileSync } from "node:child_process";
import { mkdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";

// A real, isolated Git tree with no commits, index, tags or remotes. A bare
// tree has no timestamp, so fix it for both exports.
export function sourceFixture(root, entries = []) {
  const repository = join(root, "fixture.git");
  const bin = join(root, "bin");
  mkdirSync(bin, { recursive: true });
  const git = execFileSync("/usr/bin/which", ["git"], { encoding: "utf8" }).trim();
  const env = { PATH: process.env.PATH, HOME: root, GIT_CONFIG_NOSYSTEM: "1" };
  execFileSync(git, ["init", "--quiet", "--bare", "--object-format=sha1", repository], { env });
  function object(args, input) {
    return execFileSync(git, ["--git-dir", repository, ...args], { input, env, encoding: "utf8" }).trim();
  }
  function tree(files) {
    const rows = [];
    const nested = new Map();
    for (const [path, data, mode = "100644"] of files) {
      const slash = path.indexOf("/");
      if (slash < 0) rows.push(`${mode} blob ${object(["hash-object", "-w", "--stdin"], data)}\t${path}\0`);
      else {
        const name = path.slice(0, slash);
        if (!nested.has(name)) nested.set(name, []);
        nested.get(name).push([path.slice(slash + 1), data, mode]);
      }
    }
    for (const [name, children] of nested) rows.push(`040000 tree ${tree(children)}\t${name}\0`);
    return object(["mktree", "-z"], rows.join(""));
  }
  const id = tree([["LICENSE", "Synthetic license"], ["mise-tasks/build", "#!/bin/sh\n", "100755"], ...entries]);
  const wrapper = join(bin, "git");
  writeFileSync(wrapper, `#!/bin/bash
set -eu
export GIT_DIR="$(dirname "$0")/../fixture.git" GIT_CONFIG_NOSYSTEM=1
if [ "$*" = "rev-parse HEAD" ]; then echo ${id}; exit; fi
if [[ $1 == archive || \${3:-} == archive ]]; then set -- "$@" --mtime=@1700000000; fi
exec "${git}" "$@"
`, { mode: 0o755 });
  const archive = (version = "2.0.0", options = []) =>
    execFileSync(wrapper, ["archive", id, "--format=tar.gz", "--prefix", `rs-pass-server-${version}/`, ...options],
      { env });
  return { id, archive };
}

if (import.meta.main) {
  const fixture = sourceFixture(process.cwd());
  writeFileSync("source.tar.gz", fixture.archive());
  console.log(fixture.id);
}
