import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { chmodSync, linkSync, readFileSync, renameSync, symlinkSync } from "node:fs";
import { join, resolve } from "node:path";
import { test } from "node:test";
import { sandbox } from "../../e2e/tests/sandbox.mjs";
import { requireFile } from "../desktop.mjs";
import { sourceFixture } from "./source-fixture.mjs";

const signatureFixture = "crates/crypto/src/signature_v2/rfc10073-s-with-context.bin";
const signatureSources = [
  "crates/crypto/src/signature_v2.rs", "crates/crypto/src/signature_v2/tests.rs",
  signatureFixture, "THIRD_PARTY_NOTICES.md", "mise-tasks/licensing/notices.test.mjs",
].map(path => [path, readFileSync(resolve(import.meta.dirname, "../../..", path))]);

function source(t, entries) {
  const box = sandbox(t);
  const { root, cwd, bin, file, run } = box;
  for (const name of ["tar", "dirname"]) {
    symlinkSync(execFileSync("/usr/bin/which", [name], { encoding: "utf8" }).trim(), join(bin, name));
  }
  const fixture = sourceFixture(root, entries);
  const path = join(cwd, "source.tar.gz");
  const script = resolve(import.meta.dirname, "../source.mjs");
  const check = (bytes = fixture.archive()) => {
    file(path, bytes);
    return run(process.execPath, ["--input-type=module", "-e",
      `import { verifySource } from ${JSON.stringify(script)};
       verifySource("source.tar.gz", "v2.0.0", "${fixture.id}");`]);
  };
  return { ...box, path, check, ...fixture };
}

test("a real Git export must match the reviewed tree, prefix, modes and complete stream", t => {
  const box = source(t, [
    ...signatureSources,
    ["docs/hosted.md", "public instructions"], ["AGENTS.md", "instructions"], ["CLAUDE.md", "@AGENTS.md"],
    [".claude/skills", "../.agents/skills", "120000"],
    [".agents/skills/README.md", "public skills"],
    [".gitattributes", "/.claude export-ignore\n/AGENTS.md export-ignore\n/CLAUDE.md export-ignore\n"],
  ]);
  const clean = box.check();
  assert.equal(clean.status, 0, clean.stderr);
  const listing = execFileSync("tar", ["-tvzf", box.path], { encoding: "utf8" });
  assert.match(listing, /^-rwxrwxr-x.*mise-tasks\/build$/m);
  assert.doesNotMatch(listing, /AGENTS|CLAUDE|\.claude/);
  const bytes = readFileSync(box.path);
  for (const forged of [
    box.archive("2.0.1"), box.archive("2.0.0", ["--add-virtual-file=extra:extra"]),
    box.archive("2.0.0", ["--add-virtual-file=rs-pass-server-2.0.0/LICENSE:second"]),
    box.archive("2.0.0", ["--add-virtual-file=../outside:extra"]),
    bytes.subarray(0, -1), Buffer.concat([bytes, bytes]),
  ]) {
    const result = box.check(forged);
    assert.notEqual(result.status, 0);
    assert.match(result.stderr, /differs from the tagged Git export/);
  }
  chmodSync(box.path, 0o666);
  assert.throws(() => requireFile(box.path));
  chmodSync(box.path, 0o600);
  linkSync(box.path, join(box.root, "alias"));
  assert.throws(() => requireFile(box.path));
  const other = join(box.root, "other");
  renameSync(box.cwd, other);
  symlinkSync(other, box.cwd);
  assert.throws(() => requireFile(box.path), /Unexpected link/);
});

test("the composite signature fixture ships with its tests and IETF terms", t => {
  for (const [missing] of signatureSources) {
    const box = source(t, signatureSources.filter(([path]) => path !== missing));
    const result = box.check();
    assert.notEqual(result.status, 0, missing);
    assert.match(result.stderr, /Incomplete signature sources/);
  }
  const box = source(t, signatureSources.map(([path, bytes]) =>
    [path, path === "THIRD_PARTY_NOTICES.md" ? "### IETF RFC 10073 test vector\n" : bytes]));
  assert.match(box.check().stderr, /Missing IETF terms/);
});

test("reject links, aliases, empty files, private inputs and altered binary fixtures in real Git exports", t => {
  for (const entry of [
    ["AGENTS.md"], ["CLAUDE.md"],
    ["hosted/main.mjs"], ["mise-tasks/hosted/test"], ["other/HOSTED/access"], ["hosted\\service"],
    [".agents/skills/vercel-composition-patterns/SKILL.md"], [".agents/skills/vercel-react-best-practices/file.md"],
    ["crates/vault/tests/fixtures/v0.1.0/vault.rspass", "/Users/synthetic/unpublished"],
    [signatureFixture, "substituted"],
    ["local/.env.production"], [".env.local"], ["local/signing.p8"], ["local/key.PEM.txt"],
    [".envrc"], ["local/.npmrc"], ["mise.local.toml"], ["signing.p12"], ["signing.PFX"],
    ["profile.mobileprovision"], ["profile.provisionprofile"], ["signing.jks"],
    [".appstoreconnect/private.json"], [".fastlane/cache"], ["signing.keystore"], ["key.properties"],
    ["test.exe"], ["apps/desktop/src-tauri/gen/android/gradle/wrapper/gradle-wrapper.jar", "substituted"],
    ["docs/notes.txt", "ELF\0binary"], ["local/icon.png", "fake"], ["mise-tasks/program", "ELF", "100755"],
    [".git/config"], ["lib/second\nname"], ["file.txt", ""], ["docs/index.md", "data", "100755"],
    ["docs/file", "../hosted/key", "120000"], [".claude/skills", "../hosted", "120000"],
    ["public", "one", "120000"], ["readme", "two"], ["license", "two"],
  ]) {
    const [path, data = "synthetic", mode] = entry;
    const box = source(t, [[path, data, mode], ...path === "readme" ? [["README", "one"]] : []]);
    // Git itself refuses to archive a tree containing .git. Check the preflight too.
    const result = box.check(path === ".git/config" ? "untrusted archive" : undefined);
    assert.notEqual(result.status, 0, path);
    assert.match(result.stderr, /Excluded file|Unexpected|Unreviewed source/, path);
  }
});
