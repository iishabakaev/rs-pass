import assert from "node:assert/strict";
import {
  copyFileSync, existsSync, mkdirSync, readdirSync, readFileSync, renameSync, symlinkSync,
} from "node:fs";
import { join, resolve } from "node:path";
import { test } from "node:test";
import { packaging } from "../../preview/tests/packaging.mjs";

const tasks = resolve(import.meta.dirname, "..");
const companion = "rs-pass for Safari.app";
const plugin = "Contents/PlugIns/rs-pass Safari Extension.appex";
const host = "Contents/MacOS/rs-pass-native-host";
const version = "0.2.0-rc.2";
const release = "target/browser-release";
const key = "synthetic-private-value";
const ok = result => assert.equal(result.status, 0, result.stderr);

function workspace(t) {
  const box = packaging(t, ["tar", "zip", "unzip", "cp", "mkdir", "mktemp", "mv", "rm",
    "jq", "awk", "find", "cat", "cmp", "diff", "dirname"]);
  const { root, cwd, run, stub, file } = box;
  const runner = join(root, "runner temp");
  mkdirSync(runner);
  const scripts = join(cwd, "mise-tasks/extension/safari");
  mkdirSync(scripts, { recursive: true });
  copyFileSync(join(tasks, "safari/release.sh"), join(scripts, "release.sh"));
  const invoke = (task, extra = {}) => {
    const result = run("bash", ["-ec", 'exec bash "$1" >&2', "--", join(tasks, task)], {
      GITHUB_ACTIONS: "true", RUNNER_ENVIRONMENT: "github-hosted", GITHUB_EVENT_NAME: "push",
      GITHUB_REF: "refs/tags/v" + version, GITHUB_SHA: "commit", RUNNER_TEMP: runner,
      RS_PASS_VERSION: version, GITHUB_RUN_NUMBER: "13", GITHUB_RUN_ATTEMPT: "2", ...extra,
    });
    assert.ok(!result.stderr.includes(key), "secret in command output");
    assert.deepEqual(readdirSync(runner), [], "private temporary directory left behind");
    return result;
  };
  stub("git", 'test "$*" = "rev-parse HEAD"; echo commit');
  stub("lipo", `
    test "$2 $3 $4" = "-verify_arch arm64 x86_64"
    test "$(cat "$1")" = universal
  `);
  stub("plutil", 'test "$*" != ""; echo 0.2.0');
  stub("pnpm", `
    test -z "$MATCH_PASSWORD$ASC_KEY_P8"
    test "$*" = "--filter @rs-pass/extension build:safari"
    test "$RS_PASS_SAFARI_IOS" = 0
    mkdir -p extension/.output/safari-mv3
    echo '{"version":"${version}","manifest_version":3,"permissions":["nativeMessaging","contextMenus"]}' > extension/.output/safari-mv3/manifest.json
  `);
  stub("xcodegen", 'test "$*" = "generate --quiet"');
  stub("xcodebuild", `
    test -z "$MATCH_PASSWORD$ASC_KEY_P8"
    [[ "$*" == *"-configuration Release"*CODE_SIGNING_ALLOWED=NO*"ARCHS=arm64 x86_64"* ]]
    [[ "$*" == *"MARKETING_VERSION=0.2.0 CURRENT_PROJECT_VERSION=13.2"* ]]
    while (( $# )); do
      case "$1" in
        -derivedDataPath) app="$2/Build/Products/Release/${companion}" ;;
        RS_PASS_NATIVE_HOST=*) host=\${1#*=} ;;
        RS_PASS_SAFARI_WEB=*) web=\${1#*=} ;;
      esac
      shift
    done
    ext="$app/${plugin}"
    mkdir -p "$ext/Contents/MacOS" "$app/Contents/MacOS"
    cp -R "$web" "$ext/Contents/Resources"
    cp "$host" "$ext/${host}"
    cp "$host" "$app/Contents/MacOS/rs-pass for Safari"
    cp "$host" "$ext/Contents/MacOS/rs-pass Safari Extension"
    if [ "$FAIL" = thin ]; then echo arm64 > "$ext/Contents/MacOS/rs-pass Safari Extension"; fi
  `);
  mkdirSync(join(cwd, "native/safari-extension"), { recursive: true });
  const app = join(cwd, "rs-pass.app");
  const resources = join(app, "Contents/Resources/extension");
  file(join(app, host), "universal", 0o755);
  file(join(resources, "chrome/manifest.json"), JSON.stringify({
    version: "0.2.0.2", version_name: version, manifest_version: 3, key: "public",
    permissions: ["nativeMessaging"], background: { service_worker: "background.js" },
  }));
  file(join(resources, "chrome/background.js"), "desktop resource");
  file(join(resources, "chrome/popup.html"), "popup");
  file(join(resources, "firefox/rs-pass.xpi"), "signed");
  file(join(cwd, "target/browser-firefox/rs-pass.xpi"), "signed");
  file(join(cwd, "target/browser-firefox/manifest.json"), '{"version":"0.2.0.2"}');
  mkdirSync(join(cwd, "target/browser-desktop"));
  const build = (extra = {}) => {
    ok(run("tar", ["-czf", "target/browser-desktop/rs-pass.app.tar.gz", "rs-pass.app"]));
    return invoke("release", extra);
  };
  return { ...box, build, invoke, resources };
}

test("Chromium is unpackable at its root and comes from the same desktop as Firefox", t => {
  const { cwd, build, file, run } = workspace(t);
  file(join(cwd, "extension/.output/chrome-mv3/background.js"), "stale");
  ok(build());
  ok(run("unzip", ["-q", release + "/rs-pass-chromium.zip", "-d", "chrome"]));
  assert.deepEqual(readdirSync(join(cwd, "chrome")).sort(), ["background.js", "manifest.json", "popup.html"]);
  assert.equal(readFileSync(join(cwd, "chrome/background.js"), "utf8"), "desktop resource");
});

test("a missing architecture, mismatched XPI, private link or non-release ref stops packaging", t => {
  for (const fail of ["thin", "host", "xpi", "link", "ref"]) {
    const { cwd, build, resources, file } = workspace(t);
    if (fail === "host") file(join(cwd, "rs-pass.app", host), "arm64", 0o755);
    if (fail === "xpi") file(join(resources, "firefox/rs-pass.xpi"), "other");
    if (fail === "link") symlinkSync("../firefox/rs-pass.xpi", join(resources, "chrome/foreign"));
    const result = build(fail === "ref" ? { GITHUB_REF: "refs/heads/main" } : { FAIL: fail });
    assert.notEqual(result.status, 0, fail);
    assert.ok(!existsSync(join(cwd, release)), fail);
  }
});

function signing(t) {
  const box = workspace(t);
  const { cwd, build, invoke, stub } = box;
  ok(build());
  renameSync(join(cwd, release), join(cwd, "target/browser-input"));
  stub("bundle", `
    test -z "$ASC_KEY_P8"
    if [ "$1" = install ]; then test -z "$MATCH_PASSWORD"; exit; fi
    [[ "$*" == "exec fastlane match developer_id --readonly --skip_provisioning_profiles "* ]]
    test -z "$MATCH_GIT_PRIVATE_KEY"
    test -f "$MATCH_KEYCHAIN_NAME"
    test "$(cat "$TMPDIR/deploy")" = "$MATCH_PASSWORD"
    test -f "$TMPDIR/known_hosts"
    test "$(umask)" = 0077
    echo "$MATCH_PASSWORD" >&2
    test "$FAIL" != match
  `);
  stub("openssl", 'echo ephemeral');
  stub("security", `
    case "$1" in
      create-keychain) : > "$4" ;;
      unlock-keychain) test -f "$4" ;;
      delete-keychain) rm "$2"; echo cleanup >> "$LOG" ;;
      find-identity)
        if [ "$FAIL" = identity ]; then echo '1) ab "Apple Development: Test"'; exit; fi
        echo '1) AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA "Developer ID Application: Test"' ;;
      *) exit 2 ;;
    esac
  `);
  stub("codesign", `
    if [ "$1" = --force ]; then
      [[ "$*" == *"--options runtime --timestamp --entitlements "* ]]
      test -z "$MATCH_PASSWORD$ASC_KEY_P8"
      echo "\${12}" >> "$LOG"
    elif [[ "$*" == *"-R="* ]]; then
      [[ "$*" == *"anchor apple generic"*"100.6.1.13"*"ABCD123456"* ]]
      test "$FAIL" != signature
    else
      [[ "$*" == *"--deep --strict --all-architectures"* ]]
      test "$FAIL" != verify
    fi
  `);
  ok(invoke("safari/sign", { usage_prepare: "true" }));
  const sign = (FAIL = "") => invoke("safari/sign", { FAIL, RS_PASS_TEAM_ID: "ABCD123456",
    RS_PASS_MATCH_REPO: "example/fixture", MATCH_PASSWORD: key, MATCH_GIT_PRIVATE_KEY: key });
  return { ...box, sign };
}

test("the release requires Developer ID and cleans up even on import or verification failure", t => {
  const { sign } = signing(t);
  for (const fail of ["signature", "match", "identity", "verify"]) {
    const result = sign(fail);
    assert.notEqual(result.status, 0, fail);
    if (fail !== "signature") assert.equal(result.log.at(-1), "cleanup");
  }
  const signed = sign();
  ok(signed);
  assert.deepEqual(signed.log, ["dev.rs-pass.safari.extension.host", "dev.rs-pass.safari.extension",
    "dev.rs-pass.safari", "cleanup"]);
});

test("only the repacked, stapled and verified Safari app can leave the runner", t => {
  const { cwd, sign, invoke, stub } = signing(t);
  ok(sign());
  stub("ditto", `
    if [ "$1" = -c ]; then
      test "$2 $3" = "-k --keepParent"
      cd "\${4%/*}"
      zip -qr "$5" "\${4##*/}"
    else
      unzip -q "$3" -d "$4"
    fi
  `);
  stub("xcrun", `
    case "$1 $2" in
      "notarytool submit")
        test -z "$MATCH_PASSWORD$ASC_KEY_P8"
        test "$(cat "$(dirname "$3")/key.p8")" = "${key}"
        [[ "$*" == *"--wait --output-format json"* ]]
        echo "${key}" >&2
        if [ "$FAIL" = rejected ]; then echo '{"status":"Invalid"}'; else echo '{"status":"Accepted"}'; fi
        test "$FAIL" != submit ;;
      "stapler staple") test "$FAIL" != staple; echo ticket > "$3/ticket" ;;
      "stapler validate") test -s "$3/ticket"; test "$FAIL" != validate ;;
      *) exit 2 ;;
    esac
  `);
  stub("spctl", 'test "$*" != ""; test -s "$4/ticket"; test "$FAIL" != gatekeeper');
  const archive = join(cwd, release, "rs-pass-safari-universal.zip");
  const notarize = FAIL => invoke("safari/notarize",
    { FAIL, ASC_KEY_P8: key, ASC_KEY_ID: "fixture", ASC_ISSUER_ID: "issuer" });
  for (const fail of ["submit", "rejected", "staple", "validate", "verify", "gatekeeper"]) {
    assert.notEqual(notarize(fail).status, 0, fail);
    assert.equal(existsSync(archive), false);
  }
  ok(notarize(""));
  assert.ok(existsSync(archive));
});
