import assert from "node:assert/strict";
import { mkdirSync } from "node:fs";
import { join, resolve } from "node:path";
import { test } from "node:test";
import { packaging } from "./packaging.mjs";

const tasks = resolve(import.meta.dirname, "../..");
const triple = "aarch64-apple-darwin";

// Each stub receives a fresh sandbox environment, independent of the invoking build.
function build(t, kind, task) {
  const { root, cwd, run, stub, file } = packaging(t, ["tar", "mkdir", "cat"]);
  const input = { relative: "relative build dir", absolute: join(root, "absolute build dir") }[kind];
  const destination = resolve(cwd, input ?? "target");
  const env = { DESTINATION: destination };
  if (input !== undefined) env.CARGO_TARGET_DIR = input;
  file(join(cwd, "LICENSE"));
  file(join(cwd, "THIRD_PARTY_NOTICES.md"));
  file(join(cwd, "target/release/rs-pass-native-host"), "stale");
  for (const name of ["rs-pass", "rs-pass-server"]) {
    file(join(cwd, "target", triple, "release", name), "stale");
  }
  mkdirSync(join(cwd, "native/safari-extension"), { recursive: true });
  stub("cargo", `
    case "$1" in
      build)
        test "$4" = --target
        dir="$DESTINATION/$5/release"
        mkdir -p "$dir"
        echo cli > "$dir/rs-pass"
        echo server > "$dir/rs-pass-server" ;;
      auditable)
        mkdir -p "$DESTINATION/release"
        echo host > "$DESTINATION/release/rs-pass-native-host" ;;
      *) exit 2 ;;
    esac
  `);
  stub("pnpm", 'test "$3" = build:safari');
  stub("xcodegen", 'test "$1" = generate');
  stub("xcodebuild", `
    for arg; do
      case "$arg" in
        RS_PASS_NATIVE_HOST=*) host=\${arg#*=} ;;
      esac
    done
    test "$host" = "$DESTINATION/release/rs-pass-native-host"
    cat "$host" > "$LOG"
  `);
  const result = run("bash", [join(tasks, task), triple], env);
  assert.equal(result.status, 0, result.stderr);
  if (task === "preview/binaries") {
    const archive = run("bash", ["-ec", `
      for name in rs-pass rs-pass-server; do
        tar -xOf "rs-pass-${triple}.tar.gz" "$name" >> "$LOG"
      done
    `]);
    assert.equal(archive.status, 0, archive.stderr);
    return archive.log;
  }
  return result.log;
}

for (const kind of ["unset", "relative", "absolute"]) {
  test(`preview packs only new binaries with ${kind} target dir`, t => {
    assert.deepEqual(build(t, kind, "preview/binaries"), ["cli", "server"]);
  });
  test(`Safari receives only the new native host with ${kind} target dir`, t => {
    assert.deepEqual(build(t, kind, "extension/safari/build"), ["host"]);
  });
}

function ios(t) {
  const { cwd, run, stub, file } = packaging(t,
    ["mkdir", "mktemp", "dirname", "rm", "cp", "jq", "sed", "grep"]);
  const root = join(cwd, "checkout with spaces");
  const app = join(root, "apps/desktop/src-tauri");
  file(join(root, "mise.toml"), 'rust = { version = "1.0" }');
  file(join(app, "gen/apple/rust-toolchain.toml"), 'channel = "1.0"');
  file(join(root, "mise-tasks/apple/env.sh"));
  file(join(root, "mise-tasks/mobile/archives.sh"), 'check_ipa() { test -f "$1"; }');
  stub("mise", `
    test "$1 $2" = "run mobile:ios:build"
    shift 2
    cd "$MISE_PROJECT_ROOT/apps/desktop/src-tauri"
    exec bash "$IOS_BUILD" "$@"
  `);
  stub("cargo", `
    test "$1 $2 $3" = "tauri ios build"
    shift 3
    printf '%s\\n' "$@" >> "$LOG"
  `);
  stub("xcodebuild", `
    test "$1" = -exportArchive
    : > "\${!#}/rs-pass.ipa"
  `);
  const env = {
    MISE_PROJECT_ROOT: root, IOS_BUILD: join(tasks, "mobile/ios/build"),
    RS_PASS_IOS_USE_INSTALLED_PROFILES: "1", RS_PASS_IOS_BUILD_NUMBER: "20261010.1234",
    usage_no_upload: "true",
  };
  return { root, env, run };
}

test("TestFlight gives Tauri one config path even when the checkout has spaces", t => {
  const { root, env, run } = ios(t);
  const result = run("bash", [join(tasks, "mobile/ios/testflight")], env);
  assert.equal(result.status, 0, result.stderr);
  assert.deepEqual(result.log, ["--target", "aarch64", "--archive-only", "--config",
    join(root, "target/ios/testflight/build.conf.json")]);
});

test("manual simulator and device builds preserve additional arguments", t => {
  const { root, env, run } = ios(t);
  const config = join(root, "manual config.json");
  for (const target of ["aarch64-sim", "aarch64"]) {
    if (target === "aarch64") env.IOS_BUILD_ARGS = "--target aarch64 --debug";
    const result = run("bash", ["-ec", `
      cd "$MISE_PROJECT_ROOT/apps/desktop/src-tauri"
      exec bash "$IOS_BUILD" --config "$1"
    `, "_", config], env);
    assert.equal(result.status, 0, result.stderr);
    assert.deepEqual(result.log, ["--target", target, "--debug", "--config", config]);
  }
});
