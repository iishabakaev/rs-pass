import { spawnSync } from "node:child_process";
import { copyFileSync, mkdirSync, mkdtempSync, readdirSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, posix, resolve } from "node:path";

const task = process.argv[2];
const name = process.env.E2E_NAME;
if (!["e2e:desktop:linux", "e2e:extension:firefox:linux"].includes(task) ||
    name !== task.replace(/:linux$/, "").replaceAll(":", "-")) {
  throw new Error("Run mise run e2e:desktop or mise run e2e:extension:firefox");
}

const cargo = "{apps/{cli,desktop/src-tauri,native-host,server,web-vault},crates/*,native/tauri-plugin,sdk/python/native,vendor/*,xtask}";
const web = "{apps/desktop/e2e,extension,ui}";
const inputs = [
  "Cargo.toml", "Cargo.lock", "LICENSE", "THIRD_PARTY_NOTICES.md", "mise.toml",
  "package.json", "pnpm-lock.yaml", "pnpm-workspace.yaml",
  `${cargo}/{Cargo.toml,build.rs,src/**/*.rs,tests/**/*.rs,benches/**/*.rs}`,
  "vendor/*/{README.md,LICENSE,LICENSE-MIT,LICENSE-APACHE}",
  "crates/generator/data/eff_large_wordlist.txt", "crates/health/data/*_domains.txt",
  "crates/bridge/src/diagnostics/codes.json",
  "crates/devsecrets/tests/fixtures/{ansible/*.yaml,*/sample.json}",
  "crates/import-export/tests/fixtures/{*.csv,*.json,keepass/version-*.kdbx}",
  "apps/server/{migrations/*/*.sql,src/*/*.{html,css,js}}",
  "apps/desktop/e2e/{Dockerfile,compose.yaml,entrypoint.sh}",
  "apps/desktop/isolation/index.{html,js}",
  "apps/desktop/src-tauri/{tauri.conf.json,capabilities/*.json,permissions/**/*.toml,icons/*.{png,ico,icns}}",
  `${web}/{package.json,tsconfig.json,**/*.{ts,tsx,js,css,po,html,png,svg}}`,
  "extension/public/_locales/*/messages.json", "ui/e2e/package.json",
];
const roots = ["apps/cli", "apps/desktop", "apps/native-host", "apps/server", "apps/web-vault",
  "crates", "extension", "native/tauri-plugin", "sdk/python/native", "ui", "vendor", "xtask"];
const skip = new Set(["build", "dist", "gen", "node_modules", "target", "test-results"]);

// Walk only source directories. Never follow links to local files or include hidden directories.
function stage(directory, destination) {
  for (const entry of readdirSync(directory || ".", { withFileTypes: true })) {
    if (entry.name.startsWith(".") || skip.has(entry.name)) continue;
    const file = posix.join(directory, entry.name);
    if (entry.isDirectory()) {
      if (roots.some((r) => r === file || r.startsWith(file + "/") || file.startsWith(r + "/"))) {
        stage(file, destination);
      }
    } else if (entry.isFile() && inputs.some((pattern) => posix.matchesGlob(file, pattern))) {
      const output = join(destination, file);
      mkdirSync(dirname(output), { recursive: true });
      copyFileSync(file, output);
    }
  }
}

const source = mkdtempSync(join(tmpdir(), "rs-pass-e2e-"));
try {
  stage("", source);
  const artifacts = resolve("target", name + "-artifacts");
  mkdirSync(artifacts, { recursive: true });
  const result = spawnSync("docker", [
    "compose", "-f", "apps/desktop/e2e/compose.yaml", "run", "--rm", "--build", "e2e",
    "mise", "run", task,
  ], {
    cwd: source,
    env: { ...process.env, E2E_SOURCE: source, E2E_ARTIFACTS: mkdtempSync(join(artifacts, "run-")) },
    stdio: "inherit",
  });
  if (result.error) throw result.error;
  process.exitCode = result.status ?? 1;
} finally {
  rmSync(source, { recursive: true, force: true });
}
