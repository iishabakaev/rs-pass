import assert from "node:assert/strict";
import { copyFileSync, existsSync, linkSync, mkdirSync, renameSync, symlinkSync } from "node:fs";
import { join, resolve } from "node:path";
import { test } from "node:test";
import { pathToFileURL } from "node:url";
import { packaging } from "../../preview/tests/packaging.mjs";

const extension = resolve(import.meta.dirname, "../../../extension");
const sign = resolve(import.meta.dirname, "../firefox/sign");
const versions = ["0.1.0", "0.2.0-rc.1", "0.2.0-rc.2", "0.2.0"];

async function release(box, version) {
  const root = join(box.cwd, "checkout with spaces", version);
  const config = join(root, "extension/wxt.config.ts");
  box.file(join(root, "Cargo.toml"), `[workspace.package]\nversion = "${version}"\n`);
  box.file(join(root, "extension/package.json"), '{"type":"module"}');
  box.file(join(root, "package.json"), '{"type":"module"}');
  const task = join(root, "mise-tasks/extension/firefox");
  mkdirSync(task, { recursive: true });
  for (const name of ["inputs.ts", "stage.mjs", "amo-metadata.json"]) {
    copyFileSync(resolve(import.meta.dirname, "../firefox", name), join(task, name));
  }
  copyFileSync(join(extension, "wxt.config.ts"), config);
  symlinkSync(join(extension, "node_modules"), join(root, "extension/node_modules"));
  const { default: wxt } = await import(pathToFileURL(config));
  return { root, wxt };
}

function addSources(box, root) {
  for (const path of ["pnpm-lock.yaml", "pnpm-workspace.yaml", "LICENSE", "THIRD_PARTY_NOTICES.md",
    "docs/tech/firefox-signing.md", "extension/entrypoints/background.ts", "extension/features/popup.tsx",
    "extension/lib/foo.ts", "extension/public/icon/16x16.png", "extension/locales/en/messages.po",
    "extension/lingui.config.ts", "extension/playwright.config.ts", "extension/test-setup.ts",
    "extension/vitest.config.ts", "extension/tsconfig.json", "ui/package.json", "ui/tsconfig.json",
    "ui/lingui.config.ts", "ui/vite.config.ts", "ui/src/routes/$itemId.edit.tsx"]) {
    box.file(join(root, path), "fixture");
  }
}

test("WXT accepts only literal source files and rejects private inputs before zipping", async t => {
  for (const danger of ["link", "ancestor", "hardlink", "extension/lib/local.p8", "ui/src/.hidden.ts",
    "extension/lib/private.PEM.ts", "extension/public/service.json", "ui/src/hosted/foo.ts",
    "extension/entrypoints/[ab].ts", "ui/src/.keys/normal.ts", "ui/src/alt.pkcs12"]) {
    const box = packaging(t, []);
    const { root, wxt } = await release(box, "0.2.0");
    addSources(box, root);
    const zip = { ...wxt.zip, zipSources: true };
    const check = () => wxt.hooks["zip:start"]({ config: { zip } });
    check();
    assert.ok(zip.includeSources.includes("ui/src/routes/$itemId.edit.tsx"));
    assert.ok(zip.includeSources.every(path => !path.includes("*")));
    const privateFile = join(root, "hosted/main.mjs");
    box.file(privateFile, "synthetic-source");
    if (danger === "ancestor") {
      renameSync(join(root, "ui"), join(root, "hosted/ui"));
      symlinkSync(join(root, "hosted/ui"), join(root, "ui"));
    } else if (danger === "link" || danger === "hardlink") {
      (danger === "link" ? symlinkSync : linkSync)(privateFile, join(root, "ui/src/link.ts"));
    } else {
      box.file(join(root, danger), "synthetic");
    }
    assert.throws(check, /Unsafe browser packaging input/, danger);
  }
});

function numeric(version) {
  assert.match(version, /^(0|[1-9]\d*)(\.(0|[1-9]\d*)){0,3}$/);
  const parts = version.split(".").map(Number);
  assert.ok(parts.every(part => part <= 65535) && parts.some(Boolean));
  while (parts.length < 4) parts.push(0);
  return parts.reduce((value, part) => (value << 16n) + BigInt(part), 0n);
}

function zipNames(wxt, browser) {
  const manifest = wxt.manifest({ browser });
  const expand = template => template.replaceAll("{{version}}", manifest.version)
    .replaceAll("{{browser}}", browser);
  return { artifact: expand(wxt.zip.artifactTemplate), sources: expand(wxt.zip.sourcesTemplate) };
}

test("Chrome and Firefox update from the shipped version through RCs to stable", async t => {
  const box = packaging(t, []);
  let previous = 0n;
  for (const version of [...versions, "0.2.1-rc.65534", "0.2.1"]) {
    const { wxt } = await release(box, version);
    const chrome = wxt.manifest({ browser: "chrome" });
    const firefox = wxt.manifest({ browser: "firefox" });
    if (version === "0.1.0") assert.equal(chrome.version, version);
    const current = numeric(chrome.version);
    assert.ok(current > previous);
    previous = current;
    assert.equal(firefox.version, chrome.version);
    assert.equal(chrome.version_name ?? chrome.version, version);
    assert.equal(firefox.version_name, undefined);
    t.diagnostic(`${version} -> ${chrome.version} (Chrome and Firefox)`);
    for (const browser of ["chrome", "firefox"]) {
      assert.deepEqual(zipNames(wxt, browser), {
        artifact: `rs-pass-${version}-${browser}.zip`, sources: `rs-pass-${version}-sources.zip`,
      });
    }
  }
});

test("reject ambiguous, oversized or unsupported browser versions before zipping", async t => {
  const box = packaging(t, []);
  for (const version of ["0.1.0-rc.1", "0.2.0-rc.0", "0.2.0-rc.01", "0.2.0-rc.65535",
    "0.2.0-beta.1", "65536.0.0"]) {
    await assert.rejects(release(box, version), /extension version/i);
  }
});

async function submit(t, version, failure = "") {
  const box = packaging(t, ["mkdir", "mktemp", "ln", "rm", "zip", "unzip", "cmp"]);
  symlinkSync(process.execPath, join(box.bin, "node"));
  const { root, wxt } = await release(box, version);
  addSources(box, root);
  const names = zipNames(wxt, "firefox");
  const staged = join(root, "extension/.output/firefox-mv3/rs-pass.xpi");
  box.file(staged, "previous build");
  if (failure === "ancestor") {
    renameSync(join(root, "extension/.output"), join(root, "private"));
    symlinkSync(join(root, "private"), join(root, "extension/.output"));
  }
  if (failure === "metadata") {
    const metadata = join(root, "mise-tasks/extension/firefox/amo-metadata.json");
    renameSync(metadata, join(root, "private"));
    symlinkSync(join(root, "private"), metadata);
  }
  if (failure === "sources") {
    const old = join(root, "extension/.output", `rs-pass-${version}-sources.zip`);
    box.file(join(root, "extension/.output/previous.txt"), "stale");
    const stale = box.run("zip", ["-qj", old, join(root, "extension/.output/previous.txt")]);
    assert.equal(stale.status, 0, stale.stderr);
  }
  box.stub("git", `
    test -z "$WEB_EXT_API_SECRET"
    case "$1" in
      ls-files) test "$2" = "--error-unmatch"; test "$FAIL" != untracked ;;
      diff) test "$2" = "--quiet"; test "$FAIL" != dirty ;;
      *) exit 2 ;;
    esac
  `);
  box.stub("cargo", `
    test -z "$WEB_EXT_API_KEY"
    case "$1" in
      pkgid)
        if [ "$FAIL" = pkgid ]; then exit 2; fi
        echo "rs-pass-cli@$VERSION" ;;
      run)
        [[ "$*" == *" firefox-extension accept "* ]]
        test -f "\${!#}/fixture.xpi"
        echo accept >> "$LOG" ;;
      *) exit 2 ;;
    esac
  `);
  box.stub("pnpm", `
    test -z "$WEB_EXT_API_SECRET"
    test "$*" = "--filter @rs-pass/extension exec wxt zip -b firefox --sources"
    cd "$MISE_PROJECT_ROOT"
    mkdir -p extension/.output/firefox-mv3
    echo '{}' > extension/.output/firefox-mv3/manifest.json
    zip -qj "extension/.output/$ARTIFACT" extension/.output/firefox-mv3/manifest.json
    if [ "$FAIL" != sources ]; then
      node --input-type=module -e 'import {sourceFiles} from "./mise-tasks/extension/firefox/inputs.ts";
        console.log(sourceFiles(".").join("\\n"))' | zip -q "extension/.output/$SOURCES" -@
    fi
    case "$FAIL" in
      extra) echo local > local.key; zip -q "extension/.output/$SOURCES" local.key ;;
      changed) echo different >> Cargo.toml ;;
      hidden) echo data > extension/.output/firefox-mv3/.private ;;
      link) ln -s "$MISE_PROJECT_ROOT/Cargo.toml" extension/.output/firefox-mv3/background.js ;;
      payload) echo changed >> extension/.output/firefox-mv3/manifest.json ;;
    esac
  `);
  box.stub("web-ext", `
    test "$1" = sign
    test "$WEB_EXT_API_SECRET" = fixture
    echo submit >> "$LOG"
    while [ "$#" -gt 0 ]; do
      case "$1" in
        --source-dir) test -f "$2/manifest.json" ;;
        --amo-metadata) cmp "$2" "$MISE_PROJECT_ROOT/mise-tasks/extension/firefox/amo-metadata.json" ;;
        --upload-source-code)
          unzip -p "$2" Cargo.toml | cmp - "$MISE_PROJECT_ROOT/Cargo.toml"
          echo "\${2##*/}" >> "$LOG" ;;
        --artifacts-dir) echo fixture > "$2/fixture.xpi" ;;
      esac
      shift
    done
  `);
  const result = box.run("bash", [sign], {
    MISE_PROJECT_ROOT: root, WEB_EXT_API_KEY: "fixture", WEB_EXT_API_SECRET: "fixture",
    VERSION: version, ARTIFACT: names.artifact, SOURCES: names.sources, FAIL: failure,
  });
  return { ...result, root, staged };
}

test("signing passes the matching source ZIP and signed output to the validators", async t => {
  for (const version of versions) {
    const result = await submit(t, version);
    assert.equal(result.status, 0, result.stderr);
    assert.deepEqual(result.log, ["submit", `rs-pass-${version}-sources.zip`, "accept"]);
  }
});

test("unsafe inputs or different WXT bytes stop before Mozilla sees any file", async t => {
  for (const failure of ["ancestor", "metadata", "untracked", "dirty", "extra", "changed",
    "hidden", "link", "payload"]) {
    const result = await submit(t, "0.2.0", failure);
    assert.notEqual(result.status, 0, failure);
    assert.deepEqual(result.log, [], failure);
    if (failure === "ancestor") assert.ok(existsSync(result.staged));
  }
});

test("a stale source ZIP cannot be submitted when the new build omits sources", async t => {
  const result = await submit(t, "0.2.0-rc.2", "sources");
  assert.notEqual(result.status, 0);
  assert.match(result.stderr, /Firefox source archive not found/);
  assert.deepEqual(result.log, []);
});

test("failure to read the workspace version still clears the previous staged XPI", async t => {
  const result = await submit(t, "0.2.0", "pkgid");
  assert.notEqual(result.status, 0);
  assert.deepEqual(result.log, []);
  assert.equal(existsSync(result.staged), false);
});
