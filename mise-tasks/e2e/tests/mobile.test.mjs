import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { existsSync, readFileSync, symlinkSync } from "node:fs";
import { join } from "node:path";
import test from "node:test";
import { sandbox } from "./sandbox.mjs";

const android = "mise-tasks/e2e/android";
const emulator = "mise-tasks/mobile/android/emulator";
const ios = "mise-tasks/e2e/ios";
const gradle = "apps/desktop/src-tauri/gen/android/gradlew";

function mobile(t) {
  const box = sandbox(t);
  const scripts = [android, emulator, ios, "mise-tasks/e2e/android-avd.sh"];
  for (const script of scripts) {
    if (existsSync(script)) box.file(join(box.cwd, script), readFileSync(script));
  }
  for (const tool of ["cat", "mkdir", "grep", "head", "tr", "rm", "mktemp", "sed", "jq"]) {
    const path = execFileSync("/bin/bash", ["-c", `command -v ${tool}`], { encoding: "utf8" });
    symlinkSync(path.trim(), join(box.bin, tool));
  }
  box.stub("sleep", 'if [[ "$MOBILE" != android ]]; then [[ ! -e "$HOME/tick" ]] && : >"$HOME/tick"; fi');
  return box;
}

function androidRun(t) {
  const box = mobile(t);
  box.file(join(box.cwd, gradle), '#!/bin/bash\necho "gradle $ANDROID_SERIAL $*" >>"$LOG"', 0o755);
  box.stub("nohup", 'echo "start $*" >>"$LOG"; : >"$HOME/launched"');
  box.stub("adb", String.raw`
echo "adb $*" >>"$LOG"
case "$*" in
  devices)
    echo "List of devices attached"
    printf 'phone\tdevice\nemulator-5554\tdevice\n'
    if [[ "$CASE" == offline ]]; then
      printf 'emulator-5556\toffline\n'
    elif [[ -e "$HOME/launched" || "$CASE" != absent ]]; then
      printf 'emulator-5556\tdevice\n'
    fi
    if [[ "$CASE" == list-error ]]; then exit 1; fi ;;
  "-s emulator-5554 emu avd name")
    if [[ "$CASE" == duplicate ]]; then echo rs-pass; else echo other; fi
    echo OK ;;
  "-s emulator-5556 emu avd name")
    if [[ "$CASE" == changed && -e "$HOME/built" ]]; then echo other; else printf 'rs-pass\r\nOK\r\n'; fi
    if [[ "$CASE" == late-error && -e "$HOME/installed" ]]; then exit 1; fi
    if [[ "$CASE" == name-error ]]; then exit 1; fi ;;
  *"shell getprop sys.boot_completed") printf '1\r\n' ;;
  *" install "*) : >"$HOME/installed" ;;
  *wait-for-device|*uninstall*|*install*) ;;
  *) exit 98 ;;
esac`);
  box.stub("mise", 'echo "mise $ANDROID_SERIAL $*" >>"$LOG"; : >"$HOME/built"');
  return (script, scenario) => box.run("/bin/bash", [script], {
    CASE: scenario, MOBILE: "android", ANDROID_SERIAL: "phone", EMULATOR_HEADLESS: "1",
  });
}

test("boot the dedicated AVD next to a phone and another emulator, then pin every operation", (t) => {
  const run = androidRun(t);
  const boot = run(emulator, "absent");
  assert.equal(boot.status, 0, boot.stderr);
  assert.ok(boot.log.some((line) => line.startsWith("start emulator -avd rs-pass ") &&
    line.endsWith(" -no-window")), boot.log.join("\n"));
  const app = run(android, "absent");
  assert.equal(app.status, 0, app.stderr);
  const calls = [...boot.log, ...app.log].filter((line) =>
    !/^(?:adb devices|adb -s emulator-555[46] emu avd name|start .*)$/.test(line));
  assert.deepEqual(calls, [
    "adb -s emulator-5556 shell getprop sys.boot_completed",
    "mise emulator-5556 run mobile:android:build -- --debug",
    "adb -s emulator-5556 uninstall dev.rs_pass.desktop",
    "adb -s emulator-5556 install app/build/outputs/apk/universal/debug/app-universal-debug.apk",
    "gradle emulator-5556 --console=plain :rs-pass-e2e:connectedDebugAndroidTest",
  ]);
});

for (const scenario of ["absent", "offline", "duplicate", "list-error", "name-error", "changed"]) {
  test(`no Android reset on ${scenario}`, (t) => {
    const run = androidRun(t);
    const result = run(android, scenario);
    assert.notEqual(result.status, 0, result.log.join("\n"));
    assert.deepEqual(result.log.filter((line) => !/^adb (devices|-s emulator-555[46] emu avd name)$/.test(line)),
      scenario === "changed" ? ["mise emulator-5556 run mobile:android:build -- --debug"] : []);
    if (!["absent", "changed"].includes(scenario)) {
      const boot = run(emulator, scenario);
      assert.notEqual(boot.status, 0);
      assert.ok(boot.log.every((line) => /^adb (devices|-s emulator-555[46] emu avd name)$/.test(line)));
    }
  });
}

test("a failed final lookup prevents Gradle instrumentation", (t) => {
  const result = androidRun(t)(android, "late-error");
  assert.notEqual(result.status, 0);
  assert.ok(result.log.some((line) => line.startsWith("adb -s emulator-5556 install ")));
  assert.ok(!result.log.some((line) => line.startsWith("gradle ")));
});

const foreign = "AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE";
const created = "11111111-2222-3333-4444-555555555555";

function simulator(t, extra) {
  const box = mobile(t);
  box.stub("mise", 'echo "mise $*" >>"$LOG"');
  box.stub("cargo", String.raw`
[[ "$*" == *" --vault $HOME/group/rs-pass/vault.rspass "* ]] || exit 98
if [[ "$*" == *" init --kit "* ]]; then echo "Secret Key: fixture" >"$RS_PASS_DATA_DIR/kit"; fi`);
  box.stub("xcrun", String.raw`
echo "$*" >>"$LOG"
case "$*" in
  "simctl list runtimes --json")
    echo '{"runtimes":[{"name":"iOS 26.9","version":"26.9","identifier":"old","isAvailable":true},{"name":"iOS 26.10","version":"26.10","identifier":"latest","isAvailable":true},{"name":"iOS 27","version":"27.0","identifier":"missing","isAvailable":false}]}' ;;
  "simctl list devices available --json")
    printf '{"devices":{"iOS":[{"name":"rs-pass","udid":"%s","deviceTypeIdentifier":"com.apple.CoreSimulator.SimDeviceType.iPhone-17"},{"name":"personal","udid":"%s","deviceTypeIdentifier":"com.apple.CoreSimulator.SimDeviceType.iPhone-17"}]}}\n' "$DEDICATED" "$FOREIGN" ;;
  "simctl list devices"*)
    if [[ "$BOOTED" == yes ]]; then echo "    iPhone ($FOREIGN) (Booted)"; fi ;;
  "simctl create "*)
    if [[ "$FAIL" == create ]]; then echo "$FOREIGN"; exit 1; fi
    if [[ "$FAIL" == invalid ]]; then echo booted; else echo "$CREATED"; fi ;;
  "simctl bootstatus "*) if [[ "$FAIL" == boot ]]; then exit 16; fi ;;
  "simctl get_app_container "*) mkdir -p "$HOME/group"; echo "$HOME/group" ;;
esac`);
  box.stub("xcodebuild", String.raw`
echo "test $TEST_RUNNER_RS_PASS_E2E_LANG $*" >>"$LOG"
while [[ $# -gt 0 ]]; do
  if [[ "$1" == -resultBundlePath ]]; then mkdir -p "$2"; break; fi
  shift
done
if [[ "$FAIL" == "$TEST_RUNNER_RS_PASS_E2E_LANG" ]]; then exit 65; fi`);
  const result = box.run("/bin/bash", [ios], { FOREIGN: foreign, CREATED: created, ...extra });
  return { ...result, cwd: box.cwd };
}

for (const booted of ["no", "yes"]) {
  test(`fresh iPhone with foreign Simulator booted = ${booted}, preserve both bundles`, (t) => {
    const result = simulator(t, { BOOTED: booted, FAIL: booted === "yes" ? "ru" : "" });
    assert.equal(result.status, booted === "yes" ? 65 : 0, result.log.join("\n") + result.stderr);
    assert.match(result.log[0], /simctl list runtimes --json/, result.log.join("\n"));
    assert.match(result.log[1], /^simctl create .*iPhone-17 latest$/);
    for (const line of result.log.slice(2)) {
      if (line.startsWith("mise ")) continue;
      assert.ok(line.startsWith("test ") ? line.includes(`-destination id=${created} `) :
        line.split(" ")[2] === created, line);
    }
    assert.deepEqual(result.log.filter((line) => line.startsWith("test ")).map((line) => line.split(" ")[1]),
      ["en", "ru"]);
    assert.equal(result.log.filter((line) => line === `simctl keychain ${created} reset`).length, 2);
    assert.deepEqual(result.log.slice(-2), [`simctl shutdown ${created}`, `simctl delete ${created}`]);
    const artifact = readFileSync(".github/workflows/mobile-e2e.yml", "utf8").match(/path: (.+\.xcresult)/)[1];
    assert.equal(artifact, "target/e2e-ios/result-*.xcresult");
    for (const lang of ["en", "ru"]) assert.ok(existsSync(join(result.cwd, artifact.replace("*", lang))));
  });
}

test("never reset or delete a borrowed UDID after a failed or invalid create", (t) => {
  for (const FAIL of ["create", "invalid"]) {
    const result = simulator(t, { FAIL });
    assert.notEqual(result.status, 0);
    assert.ok(result.log.some((line) => line.startsWith("simctl create ")));
    assert.ok(result.log.every((line) => /^simctl (list|create) /.test(line)), result.log.join("\n"));
  }
});

test("remove the new iPhone even when boot fails before starting the fixture", (t) => {
  const result = simulator(t, { FAIL: "boot" });
  assert.equal(result.status, 16, result.stderr);
  assert.deepEqual(result.log.slice(2), [`simctl bootstatus ${created} -b`,
    `simctl shutdown ${created}`, `simctl delete ${created}`]);
});

test("Safari can seed only the temporary Simulator's app group", (t) => {
  const result = simulator(t, { RS_PASS_E2E_SAFARI: "1", BOOTED: "yes" });
  assert.equal(result.status, 0, result.stderr);
  assert.ok(result.log.some((s) => s.startsWith(`simctl get_app_container ${created} `)));
  assert.ok(!result.log.some((s) => s.includes(foreign)));
  assert.ok(existsSync(join(result.cwd, "target/e2e-ios/result-safari.xcresult")));
  assert.equal(result.log.at(-1), `simctl delete ${created}`);
});

test("only reuse an explicit dedicated iPhone and leave it in place", (t) => {
  for (const IOS_SIMULATOR of ["booted", foreign, created]) {
    const result = simulator(t, { IOS_SIMULATOR, DEDICATED: created });
    if (IOS_SIMULATOR === created) {
      assert.equal(result.status, 0, result.stderr);
      assert.equal(result.log.filter((s) => s.startsWith(`simctl keychain ${created} `)).length, 2);
      assert.ok(!result.log.some((s) => /^simctl (create|shutdown|delete) /.test(s)));
    } else {
      assert.notEqual(result.status, 0);
      assert.ok(result.log.every((s) => s.startsWith("simctl list ")), result.log.join("\n"));
    }
  }
});
