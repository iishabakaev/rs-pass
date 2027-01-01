import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import {
  copyFileSync, existsSync, mkdirSync, readFileSync, readdirSync, renameSync, statSync, symlinkSync,
} from "node:fs";
import { join, resolve } from "node:path";
import { test } from "node:test";
import { sandbox } from "../../e2e/tests/sandbox.mjs";
import { plan } from "./plan.mjs";
import { sourceFixture } from "./source-fixture.mjs";

const scripts = resolve(import.meta.dirname, "..");
const read = path => readFileSync(path, "utf8");
const workflow = name => read(resolve(scripts, "../../.github/workflows", name));
const release = workflow("release.yml");
const desktop = workflow("desktop-release.yml");
const targets = ["aarch64-apple-darwin", "x86_64-apple-darwin", "x86_64-unknown-linux-gnu",
  "aarch64-unknown-linux-gnu", "x86_64-pc-windows-msvc"];
const matrix = {
  "macos-universal": ["universal-apple-darwin", "macos/rs-pass.app.tar.gz", "dmg/rs-pass_2.0.0_universal.dmg"],
  "linux-x64": ["", "appimage/rs-pass_2.0.0_amd64.AppImage", "deb/rs-pass_2.0.0_amd64.deb",
    "rpm/rs-pass-2.0.0-1.x86_64.rpm"],
  "linux-arm64": ["", "appimage/rs-pass_2.0.0_aarch64.AppImage", "deb/rs-pass_2.0.0_arm64.deb",
    "rpm/rs-pass-2.0.0-1.aarch64.rpm"],
  "windows-x64": ["", "msi/rs-pass_2.0.0_x64_en-US.msi"],
  "windows-arm64": ["aarch64-pc-windows-msvc", "msi/rs-pass_2.0.0_arm64_en-US.msi"],
};
const xpi = "verified synthetic XPI";
const sha = data => createHash("sha256").update(data).digest("hex");
const ok = result => assert.equal(result.status, 0, result.stderr);
const failed = result => assert.notEqual(result.status, 0);

function workspace(t) {
  const box = sandbox(t);
  const { root, bin, cwd, run, file } = box;
  for (const name of ["tar", "cmp", "jq", "mkdir", "cp", "mv", "cat", "cut", "shasum",
    "dirname", "sed", "find", "grep", "rm"]) {
    symlinkSync(execFileSync("/usr/bin/which", [name], { encoding: "utf8" }).trim(), join(bin, name));
  }
  symlinkSync(process.execPath, join(bin, "node"));
  file(join(cwd, "apps/desktop/src-tauri/tauri.conf.json"), '{"version":"2.0.0"}');
  const output = join(root, "output");
  const invoke = (program, args, extra) => {
    file(output);
    const result = run(program, args, { GITHUB_OUTPUT: output, ...extra });
    return { ...result, output: read(output) };
  };
  return { ...box, invoke };
}

function stage(box, artifact, omit = "", tagged = false) {
  const { cwd, file, invoke } = box;
  const version = box.version ?? "2.0.0";
  const [target, ...paths] = matrix[artifact].map(value => value.replace("2.0.0", version));
  const dir = join(cwd, "target", target, "release/bundle");
  file(join(dir, "dmg/unrelated.dmg"), "unrelated");
  for (const path of paths) {
    if (path === omit) continue;
    if (path.endsWith(".tar.gz")) {
      const app = join(dir, "macos/rs-pass.app/Contents");
      file(join(app, "MacOS/rs-pass-native-host"), "host", omit === "mode" ? 0o644 : 0o755);
      file(join(app, "Resources/extension/firefox/rs-pass.xpi"), xpi);
    } else {
      file(join(dir, path), "bundle");
    }
  }
  const result = invoke("node", [join(scripts, "desktop.mjs")], {
    TAURI_TARGET: target, DESKTOP_ARTIFACT: artifact, RELEASE_TAG: tagged ? `v${version}` : "",
  });
  if (omit) {
    failed(result);
    assert.equal(result.output, "");
    return;
  }
  ok(result);
  const outputs = Object.fromEntries(result.output.trim().split("\n").map(line => line.split("=")));
  if (tagged) box.recorded[artifact] = outputs[artifact];
  const staged = join(cwd, outputs.path);
  const names = readdirSync(staged);
  const targetDir = join(cwd, "artifacts", tagged ? "artifacts-desktop-" + artifact : "");
  const selected = paths.map(path => path.split("/").pop());
  assert.deepEqual(names.sort(), selected.sort());
  mkdirSync(targetDir, { recursive: true });
  for (const name of names) copyFileSync(join(staged, name), join(targetDir, name));
}

test("manual and tagged workflows select the five complete platform sets, preserving executable bits", t => {
  const box = workspace(t);
  mkdirSync(join(box.cwd, "artifacts"));
  assert.match(desktop, /steps.desktop.outputs.path[^\n]*\n +if-no-files-found: error/);
  assert.deepEqual([...desktop.matchAll(/artifact: ([\w-]+)\n/g)].map(m => m[1]), Object.keys(matrix));
  for (const artifact of Object.keys(matrix)) stage(box, artifact);
  assert.equal(readdirSync(join(box.cwd, "artifacts")).length, 10);
  ok(box.invoke("tar", ["-xzf", "artifacts/rs-pass.app.tar.gz"]));
  assert.ok(statSync(join(box.cwd, "rs-pass.app/Contents/MacOS/rs-pass-native-host")).mode & 0o111);
});

test("no upload list for a non-executable macOS host", t => stage(workspace(t), "macos-universal", "mode"));

for (const [platform, index] of [["macos-universal", 1], ["macos-universal", 2], ["linux-arm64", 3],
  ["linux-x64", 1], ["windows-x64", 1]]) {
  const missing = matrix[platform][index];
  test(`no upload list without ${missing}`, t => stage(workspace(t), platform, missing));
}

function sboms(box, manifest, broken = "") {
  const { stub, invoke, cwd, file } = box;
  stub("cargo", `
    test "$1 $2 $3 $4 $5" = "cyclonedx -q --format xml --target"
    echo "$6" >> "$LOG"
    case "$6" in
      *apple*) name=apple-native-keyring-store ;;
      *windows*) name=windows-native-keyring-store ;;
      *) name=common ;;
    esac
    if [ "$6" = "$BROKEN" ]; then name=common; fi
    mkdir -p apps/cli apps/server
    echo "<bom><name>$name</name></bom>" > "apps/cli/$8.xml"
    echo "<bom><name>server</name></bom>" > "apps/server/$8.xml"
  `);
  file(join(cwd, "target/distrib/extra.cdx.xml"), "unrelated");
  const result = invoke("bash", [join(scripts, "sbom")], {
    RELEASE_PLAN: JSON.stringify(manifest), RELEASE_TAG: manifest.announcement_tag, BROKEN: broken,
    GITHUB_REPOSITORY: "example/project",
  });
  if (broken) {
    failed(result);
    assert.equal(result.output, "");
    return;
  }
  ok(result);
  assert.deepEqual(result.log, ["all", ...targets]);
  const files = result.output.trim().split("\n").slice(1, -1);
  const expected = ["cli", "server"].flatMap(p =>
    ["", ...targets.map(t => `-${t}`)].map(s => `target/distrib/rs-pass-${p}${s}.cdx.xml`));
  assert.deepEqual(files.sort(), expected.sort());
  for (const path of files) copyFileSync(join(cwd, path), join(cwd, "artifacts", path.split("/").pop()));
}

test("the selected Apple and Windows CLI reports must include their keyring dependencies", t => {
  const box = workspace(t);
  const manifest = plan(join(box.cwd, "artifacts"), targets);
  for (const target of [targets[0], targets[4]]) sboms(box, manifest, target);
  sboms(box, manifest);
});

function releaseBox(t, version = "2.0.0", entries = []) {
  const box = workspace(t);
  const { root, cwd, stub, file, invoke } = box;
  const source = sourceFixture(root, entries);
  const tag = `v${version}`;
  const dir = join(cwd, "artifacts");
  const manifest = plan(dir, targets, source.archive(version), version);
  const artifact = (group, name) => join(dir, "artifacts-" + group, name);
  file(join(cwd, "apps/desktop/src-tauri/tauri.conf.json"), JSON.stringify({ version }));
  for (const command of ["codesign", "lipo", "xcrun"]) stub(command, "test -z \"$FAIL_CHECK\"");
  stub("plutil", "echo rs-pass-desktop");
  stub("mise", `
    echo "$*" >> "$LOG"
    case "$*" in
      "run extension:firefox:sign")
        test "$FAIL_SIGN" != 1
        mkdir -p target/extension/firefox
        printf '%s' "${xpi}" > target/extension/firefox/rs-pass.xpi ;;
      "run extension:firefox:stage-release")
        test "$(cat target/extension/firefox/rs-pass.xpi)" = "${xpi}" ;;
      *) exit 2 ;;
    esac
  `);
  stub("gh", `exec node "${join(scripts, "tests/github.mjs")}" "$@"`);
  const env = {
    RELEASE_PLAN: JSON.stringify(manifest), GITHUB_REF_NAME: tag, GITHUB_SHA: source.id,
    GITHUB_REPOSITORY: "example/project", DRAFT_ID: "17", XPI_SHA256: sha(xpi),
    ANDROID_SHA256: sha("signed phone"), WEAR_SHA256: sha("signed watch"),
    CHROMIUM_SHA256: sha("verified chrome"), SAFARI_SHA256: sha("notarized safari"),
  };
  let count = 0;
  const draft = (step, extra) => {
    const temp = join(root, "attempt-" + ++count);
    mkdirSync(temp);
    const command = step === "check" ? ["node", [join(scripts, "inventory.mjs"), "check-workflow", tag, "artifacts"]]
      : ["bash", [join(scripts, "draft.sh"), step]];
    return invoke(...command, { ...env, RUNNER_TEMP: temp, ...extra });
  };
  const sign = (fail = false) => {
    const prep = draft("prepare");
    ok(prep);
    const reuse = prep.output.includes("reuse=true");
    const result = invoke("mise", ["run", "extension:firefox:" + (reuse ? "stage-release" : "sign")],
      { FAIL_SIGN: fail ? "1" : "0" });
    if (result.status === 0 && !prep.output.includes("attached=true")) {
      ok(invoke("gh", ["release", "upload", tag, "target/extension/firefox/rs-pass.xpi"], env));
    }
    return result;
  };
  const assemble = () => {
    sboms(box, manifest);
    for (const name of readdirSync(dir)) {
      const target = targets.find(t => name.includes(t));
      const group = name.endsWith(".xml") ? "release-sbom" : target ? "build-local-" + target : "build-global";
      mkdirSync(artifact(group, ""), { recursive: true });
      renameSync(join(dir, name), artifact(group, name));
    }
    const save = (group, name) => file(artifact(group, name), JSON.stringify(manifest));
    save("plan-dist-manifest", "plan-dist-manifest.json");
    save("dist-manifest", "dist-manifest.json");
    save("build-global", "global-dist-manifest.json");
    for (const target of targets) save("build-local-" + target, target + "-dist-manifest.json");
    const digest = (group, pattern) => sha(readdirSync(artifact(group, "")).filter(name => pattern.test(name)).sort()
      .map(name => sha(readFileSync(artifact(group, name))) + "  " + name + "\n").join(""));
    env.SBOM_SHA256 = digest("release-sbom", /\.xml$/);
    env.INSTALLER_SHA256 = digest("build-global", /-installer\./);
    env.HOST_MANIFEST = JSON.stringify(manifest);
    ok(sign());
    const recorded = {};
    for (const name of Object.keys(matrix)) stage({ ...box, version, recorded }, name, "", true);
    env.DESKTOP_HASHES = JSON.stringify(recorded);
    file(artifact("browser-chromium", "rs-pass-chromium.zip"), "verified chrome");
    file(artifact("browser-safari", "rs-pass-safari-universal.zip"), "notarized safari");
    if (!manifest.announcement_is_prerelease) {
      file(artifact("mobile-android", "rs-pass-android-universal.apk"), "signed phone");
      file(artifact("mobile-android", "rs-pass-wear-os.apk"), "signed watch");
    }
  };
  const approve = () => {
    const result = draft("check");
    ok(result);
    env.VERIFIED_HASHES = result.output.trim().slice("hashes=".length);
  };
  return { ...box, manifest, draft, sign, artifact, assemble, approve, visible: () => existsSync(join(cwd, "visible")) };
}

test("the global job emits an independent installer digest and deduplicated upload paths", t => {
  const { stub, invoke, cwd, file } = workspace(t);
  const dir = join(cwd, "target/distrib");
  const installers = ["cli", "server"].flatMap(p => ["ps1", "sh"].map(ext => `rs-pass-${p}-installer.${ext}`));
  for (const name of installers) file(join(dir, name), "installer");
  const files = [...installers, "source.tar.gz", "source.tar.gz.sha256", "sha256.sum"].map(name => join(dir, name));
  const upload_files = [...files, ...files.slice(-3), "target/distrib/rs-pass-cli.cdx.xml", "target/distrib/rs-pass-server.cdx.xml"];
  file(join(cwd, "dist-manifest.json"), JSON.stringify({ upload_files }));
  stub("sha256sum", 'exec shasum -a 256 "$@"');
  const step = release.split("  build-global-artifacts:\n")[1]
    .match(/# Parse out what we just built[\s\S]*?} >> "\$GITHUB_OUTPUT"/)[0];
  const result = invoke("bash", ["-eo", "pipefail", "-c", step]);
  ok(result);
  const digest = sha(installers.map(name => sha("installer") + "  " + name + "\n").join(""));
  assert.deepEqual(result.output.trim().split("\n"), ["installers=" + digest, "paths<<EOF", ...files.sort(), "EOF"]);
});

test("dist requires every producer, with separate downloads and no manual publication", () => {
  const [before, announce] = release.split("\n  announce:\n");
  assert.doesNotMatch(before, /gh release (create|edit|upload)|branches:|workflow_dispatch:|always\(\)/);
  assert.match(before, /host:\n +needs:[\s\S]*?- custom-release-sbom/);
  assert.match(before, /custom-desktop-release:\n +needs:\n +- plan\n +- host/);
  assert.match(announce, /needs: \[plan, build-global-artifacts, custom-release-sbom, host, custom-desktop-release\]/);
  assert.match(announce, /!cancelled\(\).*needs.custom-desktop-release.result == 'success'/);
  assert.doesNotMatch(announce, /skipped|always\(\)|artifacts\/\*/);
  assert.match(announce, /VERIFIED_HASHES: .*needs.custom-desktop-release.outputs.hashes/);
  assert.match(announce, /run: bash mise-tasks\/release\/draft.sh announce/);
  assert.match(desktop, /complete:\n +if: .* !cancelled\(\) && inputs.plan != '' .*\n +needs: \[firefox, bundle, browsers, android\]/);
  assert.match(desktop, /needs.android.result == .*announcement_is_prerelease && 'skipped' \|\| 'success'/);
  assert.match(desktop, /browsers:\n +needs: bundle/);
  assert.match(desktop, /android:\n +needs: firefox\n +if: .*!fromJSON\(inputs.plan\).announcement_is_prerelease/);
  assert.match(desktop, /run: mise run release:versions --check[\s\S]*run: bash mise-tasks\/release\/draft.sh prepare/);
  assert.match(desktop, /if: inputs.plan == ''\n +run: mise run release:versions\n/);
  for (const yaml of [desktop, announce]) assert.match(yaml, /pattern: artifacts-\*\n +path: artifacts\n +merge-multiple: false/);
  assert.match(desktop, /if: steps.release.outputs.reuse == 'true'\n +run: mise run extension:firefox:stage-release/);
  assert.match(desktop, /if: steps.release.outputs.reuse != 'true'[\s\S]*run: mise run extension:firefox:sign/);
  assert.match(desktop, /inputs.plan != '' && 'artifacts-'/);
  assert.match(desktop, /name: firefox-payload[\s\S]*if: steps.release.outputs.attached != 'true'[\s\S]*gh release upload/);
});

test("nested release jobs receive only their own signing secrets", () => {
  const apple = ["ASC_KEY_ID", "ASC_ISSUER_ID", "ASC_KEY_P8", "APPLE_TEAM_ID",
    "MATCH_PASSWORD", "MATCH_GIT_PRIVATE_KEY", "RS_PASS_MATCH_REPO"];
  const keys = ["ANDROID_KEYSTORE_BASE64", "ANDROID_KEYSTORE_PASSWORD"];
  function passed(yaml, name, secrets) {
    const call = yaml.split(`uses: ./.github/workflows/${name}.yml\n`)[1].split(/^  \S/m)[0];
    const mappings = call.match(/^    secrets:\n((?:      .+\n)+)/m)[1].trimEnd().split("\n");
    assert.deepEqual(mappings.sort(), secrets.map(key => `      ${key}: \${{ secrets.${key} }}`).sort());
  }
  passed(release, "desktop-release", [...apple, "WEB_EXT_API_KEY", "WEB_EXT_API_SECRET"]);
  for (const key of keys) {
    assert.ok(desktop.includes(`      ${key}:\n        required: false\n`));
    assert.equal(desktop.split("secrets." + key).length, 2);
  }
  for (const [name, secrets, job] of [["release-android", keys, "sign"], ["release-browsers", apple, "safari"]]) {
    passed(desktop, name, secrets);
    const yaml = workflow(name + ".yml");
    const [before, signing] = yaml.split(`\n  ${job}:\n`);
    const declared = before.split("    secrets:\n")[1].split("    outputs:\n")[0];
    assert.deepEqual(declared.trimEnd().split(/\n(?=      \w)/).sort(),
      secrets.map(key => `      ${key}:\n        required: true`).sort());
    assert.doesNotMatch(before, /environment:|secrets\.|contents: write/);
    assert.deepEqual([...signing.matchAll(/secrets\.(\w+)/g)].map(m => m[1]).sort(), [...secrets].sort());
    assert.doesNotMatch(yaml, /secrets: inherit|contents: write/);
  }
  const android = workflow("release-android.yml");
  assert.match(workflow("release-browsers.yml"), /if: .*github.ref_protected/);
  assert.match(android, /cache-mode: none/);
  assert.match(android, /  sign:\n[^]*?environment: android-release/);
  assert.match(android, /id: sign\n        env:\n +ANDROID_KEYSTORE_BASE64: .*\n +ANDROID_KEYSTORE_PASSWORD: .*\n +ANDROID_CERT_SHA256: .*vars\.ANDROID_CERT_SHA256/);
});

test("tag, repository, platform and signing failures leave no public release", t => {
  const box = releaseBox(t);
  const wrongTag = box.draft("prepare", { GITHUB_REF_NAME: "v2.0.1" });
  failed(wrongTag);
  assert.deepEqual(wrongTag.log, []);
  failed(box.draft("prepare", { GITHUB_REPOSITORY: "wrong/project" }));
  failed(box.draft("prepare", { FAULT: "moved" }));
  failed(box.draft("prepare", { FAULT: "offline" }));
  failed(box.draft("prepare", { FAULT: "empty" }));
  const partial = structuredClone(box.manifest);
  partial.ci.github.artifacts_matrix.include.pop();
  failed(box.draft("prepare", { RELEASE_PLAN: JSON.stringify(partial) }));
  assert.equal(existsSync(join(box.cwd, "draft")), false);
  failed(box.sign(true));
  failed(box.draft("prepare", { FAULT: "edited" }));
  box.file(join(box.cwd, "draft/debug.apk"), "unrelated");
  failed(box.draft("prepare"));
  failed(box.invoke("bash", [join(scripts, "sign-macos.sh")]));
  assert.equal(box.visible(), false);
});

test("an interrupted first draft upload rechecks the saved payload before attaching it", t => {
  const box = releaseBox(t);
  ok(box.draft("prepare"));
  const previous = join(box.cwd, "target/retry-firefox/rs-pass.xpi");
  const attached = join(box.cwd, "draft/rs-pass.xpi");
  box.file(previous, "stale");
  failed(box.sign());
  assert.equal(existsSync(attached), false);
  box.file(previous, xpi);
  const retry = box.sign();
  ok(retry);
  assert.deepEqual(retry.log, ["run extension:firefox:stage-release"]);
  assert.equal(read(attached), xpi);
  assert.equal(box.visible(), false);
});

test("matching dist checksums cannot authorize private source contents", t => {
  const box = releaseBox(t, "2.0.0", [["hosted/main.mjs", "private"]]);
  box.assemble();
  const result = box.draft("check");
  failed(result);
  assert.match(result.stderr, /Excluded file in source archive/);
  assert.deepEqual(result.log, []);
});

test("reject missing, misplaced, unapproved and corrupted release files before announce", t => {
  const box = releaseBox(t);
  const { artifact, file, draft, cwd } = box;
  box.assemble();
  box.approve();
  const reserve = join(cwd, "held");
  for (const [group, name] of [
    ["release-sbom", "rs-pass-server-x86_64-pc-windows-msvc.cdx.xml"],
    ["desktop-windows-arm64", "rs-pass_2.0.0_arm64_en-US.msi"],
    ["mobile-android", "rs-pass-wear-os.apk"], ["mobile-android", "rs-pass-android-universal.apk"],
    ["browser-safari", "rs-pass-safari-universal.zip"], ["browser-chromium", "rs-pass-chromium.zip"],
    ["build-local-" + targets[0], "rs-pass-cli-aarch64-apple-darwin.tar.xz"],
    ["build-global", "source.tar.gz"],
  ]) {
    const path = artifact(group, name);
    renameSync(path, reserve);
    failed(draft("check"));
    file(path, "substitute");
    if (group === "release-sbom") failed(draft("announce"));
    else failed(draft("check"));
    renameSync(reserve, path);
  }
  for (const name of ["notes.txt", "rs-pass-wear-os.apk", "sign.p8", "debug.apk", "other-dist-manifest.json"]) {
    const path = artifact("browser-chromium", name);
    file(path, "unrelated");
    failed(draft("check"));
    renameSync(path, reserve);
  }
  const link = artifact("browser-safari", "rs-pass-safari-universal.zip");
  renameSync(link, reserve);
  symlinkSync(reserve, link);
  failed(draft("check"));
  renameSync(reserve, link);
  const sumfile = artifact("build-global", "sha256.sum");
  const sum = read(sumfile);
  file(sumfile, sum + sum);
  failed(draft("check"));
  file(sumfile, sum);
  for (const key of ["ANDROID_SHA256", "WEAR_SHA256", "XPI_SHA256", "SAFARI_SHA256", "CHROMIUM_SHA256"]) {
    failed(draft("check", { [key]: "" }));
    failed(draft("check", { [key]: "b".repeat(64) }));
  }
  failed(draft("check", { DESKTOP_HASHES: "{}" }));
  assert.equal(box.visible(), false);
});

function downloads(box, version, count) {
  const dir = join(box.cwd, "visible");
  const files = readdirSync(dir);
  const notes = read(join(box.cwd, "notes.md"));
  assert.equal(files.length, count);
  const sums = read(join(dir, "SHA256SUMS")).trimEnd().split("\n");
  assert.deepEqual(sums, files.filter(n => n !== "SHA256SUMS").sort().map(n => sha(readFileSync(join(dir, n))) + " *" + n));
  const links = new Set([...notes.matchAll(/\]\(https:\/\/github.com\/example\/project\/releases\/download\/([^/]+)\/([^)]+)\)/g)]
    .map(([, tag, file]) => { assert.equal(tag, "v" + version); return file; }));
  assert.deepEqual(links, new Set(files.filter(name => !/(\.xml|\.json|\.sha256|\.sum)$/.test(name))));
  assert.doesNotMatch(notes, /latest|\.aab|\.ipa|preview|\.cdx\.xml|\/actions\//);
  assert.equal(read(join(dir, "rs-pass.xpi")), xpi);
  assert.equal(existsSync(join(box.cwd, "draft")), false);
  return notes;
}

test("publish only a fully checked stable draft, resume without overwriting uploads", t => {
  const box = releaseBox(t);
  box.assemble();
  box.approve();
  const { sign, file, draft, visible, cwd } = box;
  const attached = join(cwd, "draft/rs-pass.xpi");
  file(attached, "wrong");
  failed(sign());
  failed(draft("announce"));
  file(attached, xpi);
  const retry = sign();
  ok(retry);
  assert.deepEqual(retry.log, ["run extension:firefox:stage-release"]);
  for (const fault of ["duplicate", "moved", "offline", "wrong-commit", "starter", "no-digest"]) {
    failed(draft("announce", { FAULT: fault }));
  }
  failed(draft("announce", { DRAFT_ID: "23" }));
  failed(draft("announce", { VERIFIED_HASHES: "{}" }));
  failed(draft("announce", { HOST_MANIFEST: "{}" }));
  failed(draft("announce", { SBOM_SHA256: "f".repeat(64) }));
  failed(draft("announce", { INSTALLER_SHA256: "" }));
  for (const name of ["sign.p8", "debug.apk", "sha256.sum"]) {
    const path = join(cwd, "draft", name);
    file(path, "unexpected");
    const result = draft("announce");
    failed(result);
    assert.ok(result.log.every(call => !/upload|DELETE|PATCH/.test(call)));
    renameSync(path, join(cwd, "held"));
  }
  const edited = draft("announce", { FAULT: "edited" });
  failed(edited);
  assert.ok(edited.log.every(call => !/upload|DELETE|PATCH/.test(call)));
  failed(draft("announce", { FAULT: "partial" }));
  assert.equal(readdirSync(join(cwd, "draft")).length, 2);
  failed(draft("announce", { FAULT: "missing" }));
  failed(draft("announce", { FAULT: "late-move" }));
  failed(draft("announce", { FAULT: "late-edit" }));
  assert.equal(visible(), false);
  const last = draft("announce");
  ok(last);
  assert.equal(last.log.some(call => call.includes("upload")), false);
  const body = downloads(box, "2.0.0", 56);
  assert.match(body, /Signed APKs/);
  failed(draft("announce"));
});

test("reject a server-side replacement even if the upload command succeeds", t => {
  const box = releaseBox(t);
  box.assemble();
  box.approve();
  failed(box.draft("announce", { FAULT: "replace" }));
  assert.equal(box.visible(), false);
});

test("candidates keep all existing desktop, browser, CLI and server assets without APKs", t => {
  const version = "2.0.0-rc.3";
  const box = releaseBox(t, version);
  box.assemble();
  box.approve();
  box.file(box.artifact("mobile-android", "rs-pass-wear-os.apk"), "unexpected");
  failed(box.draft("check"));
  renameSync(box.artifact("mobile-android", ""), join(box.cwd, "discarded"));
  ok(box.draft("announce"));
  const body = downloads(box, version, 54);
  assert.match(body, /no APKs for release candidates/);
  assert.doesNotMatch(body, /\.apk/);
  box.stub("mise", 'test "$1 $2 $3" = "run desktop:build --config"; cat "$4" >> "$LOG"');
  const wix = box.invoke("bash", [join(scripts, "bundle.sh")], { TAURI_BUNDLES: "msi" });
  ok(wix);
  assert.equal(JSON.parse(wix.log[0]).bundle.windows.wix.version, "2.0.0.3");
});

test("each dist job selects the mise pin for cli-extras and dist, even on a different host Rust", t => {
  const box = workspace(t);
  const local = release.split("\n  build-local-artifacts:")[1].split("\n  build-global-artifacts:")[0];
  const steps = local.split("\n").map(line => line.trim().replace(/^run: "?|"?$/g, ""))
    .filter(line => /^(bash mise-tasks\/release\/rust.sh|rustc -Vv|cargo run|dist build)/.test(line));
  assert.equal(steps.length, 5);
  assert.match(steps[0], /rust.sh/);
  assert.match(steps[2], /-- cli-extras/);
  assert.match(steps[4], /dist build/);
  box.stub("git", 'test "$*" = "ls-tree --name-only HEAD -- hosted mise-tasks/hosted"');
  box.stub("rustup", 'test "$1 $2" = "toolchain install"; echo "$3" > installed');
  box.stub("rustc", 'test "$1" = -Vv; echo "release: ${RUSTUP_TOOLCHAIN:-1.80.0}"');
  for (const tool of ["cargo", "dist"]) {
    box.stub(tool, `echo "${tool}: $(rustc -Vv)" >> "$LOG"`);
  }
  for (const pin of ["1.99.1", "1.99.2"]) {
    box.file(join(box.cwd, "mise.toml"), `[tools]\nrust = { version = "${pin}" }\n`);
    const env = join(box.root, "github-env");
    box.file(env);
    ok(box.invoke("bash", [join(scripts, "rust.sh")], { GITHUB_ENV: env }));
    assert.equal(read(env), `RUSTUP_TOOLCHAIN=${pin}\n`);
    const result = box.invoke("bash", ["-ec", [...steps.slice(1, 4), "dist build"].join("\n")],
      { RUSTUP_TOOLCHAIN: read(env).trim().split("=")[1] });
    ok(result);
    assert.deepEqual(result.log, [`cargo: release: ${pin}`, `dist: release: ${pin}`]);
  }
});

test("release PR rewrites include only synced manifests after a locked fuzz check", t => {
  const box = workspace(t);
  const pr = workflow("release-plz.yml");
  assert.match(pr, /release:versions --check[\s\S]*release-plz release --git-token/);
  assert.match(pr, /release-plz release-pr .*--output json[\s\S]*sync-pr.sh/);
  box.stub("git", 'echo "$*" >> "$LOG"; if [ "$1" = diff ]; then exit 1; fi');
  box.stub("mise", 'echo "$*" >> "$LOG"; if [ "$2" = fuzz:check ]; then exit "$FUZZ"; fi');
  const args = [join(scripts, "sync-pr.sh"), "pr.json"];
  box.file(join(box.cwd, "pr.json"), '{"prs":[]}');
  assert.deepEqual(box.invoke("bash", args).log, []);
  box.file(join(box.cwd, "pr.json"), '{"prs":[{"head_branch":"release-plz-test"}]}');
  const blocked = box.invoke("bash", args, { FUZZ: "1" });
  failed(blocked);
  assert.equal(blocked.log.at(-1), "run fuzz:check");
  const synced = box.invoke("bash", args, { FUZZ: "0" });
  ok(synced);
  assert.deepEqual(synced.log.slice(2, 5),
    ["run release:versions", "run release:versions --check", "run fuzz:check"]);
  assert.match(synced.log.at(-2), /commit -s .* -- fuzz\/Cargo.lock .*tauri.conf.json .*Info.plist$/);
  assert.equal(synced.log.at(-1), "push origin HEAD:refs/heads/release-plz-test");
});
