import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdirSync, readFileSync, readdirSync } from "node:fs";
import { join, resolve } from "node:path";
import { test } from "node:test";
import { sandbox } from "../e2e/tests/sandbox.mjs";

const read = path => readFileSync(path, "utf8").replaceAll("\r\n", "\n");
const notices = "THIRD_PARTY_NOTICES.md";
const verbatim = /^```text\n([\s\S]*?)^```$/gm;
const sha256 = text => createHash("sha256").update(text).digest("hex");
const workspace = read("Cargo.toml").split("[workspace.package]")[1].split("\n[")[0];
const repository = /^repository = "([^"]+)"$/m.exec(workspace)[1];
const version = /^version = "([^"]+)"$/m.exec(workspace)[1];
const originals = ["LICENSE", "vendor/keepass/LICENSE", "vendor/zxcvbn/LICENSE",
  "vendor/netwatch/LICENSE-MIT", "vendor/netwatch/LICENSE-APACHE",
  "vendor/password-rules-parser/LICENSE-MIT"].map(path => [path, read(path).trimEnd()]);

function checkRecipient(text) {
  assert.doesNotMatch(text, /\bhosted\//i, "packaged notices reference private sources");
  for (const [path, original] of originals) {
    assert.ok(text.includes(original), `missing full text from ${path}`);
  }
  assert.doesNotMatch(text, /\]\((?!https?:\/\/|#)/, "license link requires a checkout");
  // The verbatim CC BY text contains historical HTTP links.
  assert.doesNotMatch(text.replace(verbatim, ""), /\]\(http:\/\//, "use HTTPS in the notice");
  assert.ok(text.includes("rs-pass --version") && text.includes("rs-pass-server --version"));
  const source = text.match(/https:\/\/[^\s`]+\/source\.tar\.gz/)?.[0];
  assert.equal(source?.replace("{version}", version), `${repository}/releases/download/v${version}/source.tar.gz`);
}

test("the bundled domain lists and objc2 bindings match the reviewed notices", () => {
  const text = read(notices);
  assert.ok(read("Cargo.lock").includes('name = "objc2-local-authentication"\nversion = "0.3.2"'));
  assert.ok(text.includes("objc2-local-authentication 0.3.2"));
  const licenses = new Set(Array.from(text.matchAll(verbatim), match => sha256(match[1])));
  for (const [revision, digest] of [
    ["madsmtm/objc2/blob/7b1abfd750a2cacaea71d6a56ecfb83cb7de560b", "7f976f7e9cb2d87df7230606feb932c3f21ac0e664045a775b600046ff850c54"],
    ["2factorauth/twofactorauth/blob/9352ff53a84327e9262c5e75c34152467c0c72e7", "2c5dc9867824c9f38ce4ce58f6fd37c2ebc6a74f0dce25e963f44d0ace50fcd6"],
    ["2factorauth/passkeys/blob/ede77017c46bbdcf2a7366f3aee325162ce2edef", "cbd4f1ebd5cfa24ce411b5e6b584a69264d7f7edaf17e8b45fa5a95c8d7f2434"],
  ]) {
    assert.ok(licenses.has(digest), `missing or changed LICENSE.md from ${revision}`);
    assert.ok(text.includes(`https://github.com/${revision}/LICENSE.md`), revision);
  }
  for (const [file, digest] of [
    ["totp_domains.txt", "c11db91bb0480244297476aae40e362e28133b67bb0c700b44f0b64a81826f5a"],
    ["passkey_domains.txt", "5fad794017a36874c5de02602804b7d53013bc5b63e2f0bfae023d395d02e602"],
  ]) {
    assert.equal(sha256(read(`crates/health/data/${file}`)), digest, `review ${file} attribution after refresh`);
  }
});

test("each locked Dalek package has its own complete upstream license", () => {
  const text = read(notices);
  const keysRevision = "07bef73ff85998a206cd2cea7f2605c801d0d1c9";
  const sources = [
    ["curve25519-dalek", "5.1.1", "521c6bb3a2b001d03920e3ba4bdda7b1579f5084", "f83457b950be53bc3f9d4103c77e39d4d532d98396094524928ae8b5b6add1b9"],
    ["ed25519-dalek", "3.0.0", keysRevision, "7b6a19666b1304f2dec9202b0dd2d92ca220558aa23f07d4c5e86dbd271050b9"],
    ["x25519-dalek", "3.0.0", keysRevision, "6fe6d6a54d0190972a733d1292ac9a8679fc76e6899cbe871b85ce38c2f887f4"],
  ];
  for (const path of ["Cargo.lock", "fuzz/Cargo.lock"]) {
    const locked = read(path).matchAll(/^name = "((?:curve|ed|x)25519-dalek)"\nversion = "([^"]+)"$/gm);
    assert.deepEqual(Array.from(locked, match => match.slice(1)), sources.map(row => row.slice(0, 2)), path);
  }
  for (const [pkg, version, revision, digest] of sources) {
    const name = `${pkg} ${version}`;
    const section = text.split(`### ${name}\n`)[1]?.split("\n### ")[0];
    const url = `https://github.com/dalek-cryptography/curve25519-dalek/blob/${revision}/${pkg}/LICENSE`;
    assert.ok(section?.includes(url), `missing source for ${name}`);
    assert.deepEqual(Array.from(section.matchAll(verbatim), match => sha256(match[1])), [digest], name);
  }
});

function reviewedSection(text, name, digests) {
  const section = text.split(`### ${name}\n`)[1]?.split("\n### ")[0];
  assert.ok(section, `missing notice for ${name}`);
  assert.deepEqual(Array.from(section.matchAll(verbatim), match => sha256(match[1])), digests, name);
  return section;
}

test("the native TLS notices match the reviewed archives, file headers and shared Apache license", () => {
  const text = read(notices);
  const locked = read("Cargo.lock").split("[[package]]\n").filter(pkg => /^name = "(ring|rustls-webpki)"/.test(pkg));
  const identity = pkg => Array.from(pkg.matchAll(/^(?:name|version|checksum) = "([^"]+)"$/gm), match => match[1]);
  assert.deepEqual(locked.map(identity), [
    ["ring", "0.17.14", "a4689e6c2294d81e88dc6261c768b63bc4fcdb852be6d1352498b114f61383b7"],
    ["rustls-webpki", "0.103.16", "4443b1b6d39d7c663139942cc4558262562d2c84123bb6282ef177009ca8b281"],
  ]);
  const ring = reviewedSection(text, "ring 0.17.14", [
    "b3d734001a94efff3579978d953391aa7115f877657d25eb54037a43875d078a",
    "aaf5b2b582dcc0c2dc1b25aa191c2dcd508a8790eaf2592dad58ce0efed7cc75",
    "f025ccfb7dfb6bdfedc75ca0f67acc69e6fb4998143d834f7c2f38a29989680f",
    "de89c8dfe773c41b18dac41442f648ca1c14fc26593ad45362ce9cbdad3da183",
    "9eacbcb81be660840c714a560a9d65ba07913db98dd4baf969f78dd499fdd60f",
    "6ee2ed6c77710de911761acd5fc1ad1da00f476beb1a7ef27e78c2d1858deafc",
  ]);
  const source = "https://github.com/briansmith/ring/blob/2723abbca9e83347d82b056d5b239c6604f786df";
  for (const file of ["LICENSE", "LICENSE-other-bits", "LICENSE-BoringSSL", "third_party/fiat/LICENSE",
    "third_party/fiat/AUTHORS", "src/polyfill/once_cell/LICENSE-APACHE", "src/polyfill/once_cell/LICENSE-MIT",
    "src/polyfill/slice.rs"]) {
    assert.ok(ring.includes(`](${source}/${file})`), file);
  }
  assert.match(text, /^### Apache License 2\.0 .*\bring\b/m);
  assert.equal(text.match(/^ *Version 2\.0, January 2004$/gm)?.length, 1);
  const webpki = reviewedSection(text, "rustls-webpki 0.103.16", [
    "8f43f3868cdc59a3251576b31708cfbb5c939cbc967dd301509f923ac8abeb3b",
    "5b698ca13897be3afdb7174256fa1574f8c6892b8bea1a66dd6469d3fe27885a",
  ]);
  assert.ok(webpki.includes("https://github.com/rustls/webpki/blob/8ecdcc76f56b68fda67a6adf7976f5eed5006a4c/LICENSE"));
});

test("Windows x64 and ARM64 notices retain the Microsoft license and reviewed packages", () => {
  const section = reviewedSection(read(notices), "Rust for Windows", [
    "c2cfccb812fe482101a8f04597dfc5a9991a6b2748266c47ac91b6a5aae15383",
  ]);
  const lock = read("Cargo.lock");
  const packages = [
    ["windows-sys", "0.52.0", "0.59.0", "0.60.2", "0.61.2"],
    ["windows-targets", "0.52.6", "0.53.5"],
    ["windows-link", "0.2.1"],
    ["windows_aarch64_msvc", "0.52.6", "0.53.1"],
    ["windows_x86_64_msvc", "0.52.6", "0.53.1"],
  ];
  const links = /\[(windows[\w-]* [\d.]+)\]\(https:\/\/github\.com\/microsoft\/windows-rs\/tree\/[a-f0-9]{40}\/crates\//g;
  const expected = packages.flatMap(([name, ...versions]) => versions.map(version => {
    assert.ok(lock.includes(`name = "${name}"\nversion = "${version}"`), `${name} ${version}`);
    return `${name} ${version}`;
  }));
  assert.deepEqual(Array.from(section.matchAll(links), match => match[1]).sort(), expected.sort());
});

test("the RFC 10073 fixture retains its IETF attribution and Revised BSD terms", () => {
  const section = reviewedSection(read(notices), "IETF RFC 10073 test vector", [
    "9f599c08b220236bfa9b2da594495d6767c6ebb3ffd58ed847979a0a7626d3d0",
  ]);
  const file = "rfc10073-s-with-context.bin";
  assert.ok(section.includes("[IETF RFC 10073, Appendix E](https://www.rfc-editor.org/rfc/rfc10073.html#appendix-E)"));
  assert.ok(section.includes("M. Ounsworth, J. Gray, M. Pala, J. Klaußner and S. Fluhrer"));
  assert.ok(section.includes("Copyright (c) 2026 IETF Trust and the persons identified as the document authors."));
  assert.ok(section.includes("https://trustee.ietf.org/documents/trust-legal-provisions/tlp-5/"));
  assert.ok(section.includes("id-MLDSA65-Ed25519-SHA512") && section.includes("sWithContext") && section.includes(file));
  assert.equal(sha256(readFileSync(`crates/crypto/src/signature_v2/${file}`)),
    "392f002608faab90bac3d0f0aa5f5bdf57df244464225a4af3b59b5b68f51187");
});

test("the shared Rust MIT notice retains all reviewed copyrights and locked versions", () => {
  const section = read(notices).split("### Rust dependencies under the MIT license\n")[1]?.split("\n### ")[0];
  assert.ok(section, "missing Rust MIT notices");
  const blocks = Array.from(section.matchAll(verbatim), match => match[1]);
  assert.deepEqual(blocks.map(sha256), ["80c5fb9e45b9ea5b6d447a9d895e811eaa660a69d23914de68e72cba35147063"]);
  const locks = [read("Cargo.lock"), read("fuzz/Cargo.lock")];
  for (const paragraph of blocks[0].split("\n\nPermission is hereby granted")[0].split("\n\n")) {
    for (const pair of paragraph.split("\n")[0].split(", ")) {
      const [name, version] = pair.split(" ");
      assert.ok(locks.some(lock => lock.includes(`name = "${name}"\nversion = "${version}"`)), pair);
    }
  }
});

test("the fuzz-only libfuzzer-sys notice preserves the wrapper and compiler-rt terms", () => {
  assert.doesNotMatch(read("Cargo.lock"), /^name = "libfuzzer-sys"$/m);
  const locked = read("fuzz/Cargo.lock").matchAll(/^name = "libfuzzer-sys"\nversion = "([^"]+)"$/gm);
  assert.deepEqual(Array.from(locked, match => match[1]), ["0.4.13-rs-pass.1"]);
  const section = read(notices).split("### libfuzzer-sys 0.4.13-rs-pass.1\n")[1]?.split("\n### ")[0];
  assert.ok(section?.includes("rust-fuzz/libfuzzer/blob/719e4efb9b8857ebaa782ae59376c8cbb78fed0f/LICENSE-MIT"));
  assert.ok(section.includes("llvm/llvm-project/blob/a47b42eb9f9b302167b4fc413e6c92798d65dd0b/compiler-rt/LICENSE.TXT"));
  assert.deepEqual(Array.from(section.matchAll(verbatim), match => sha256(match[1])), [
    "0621878e61f0d0fda054bcbe02df75192c28bde1ecc8289cbd86aeba2dd72720",
    "ddabf2be4dbf3d983bce354836ed5b72221aba21e807e308948f182423c79306",
    "d4a5cf5c80246fd95a478ce3ee391f57282ce648d35e688f25fea464ee28594f",
  ]);
});

test("the site rules parser has no terminal renderer in the Rust locks or notices", () => {
  for (const path of ["Cargo.lock", "fuzz/Cargo.lock"]) {
    assert.doesNotMatch(read(path), /^name = "(?:pretty-lint|colored)"$/m, path);
  }
  assert.doesNotMatch(read(notices), /\b(?:pretty-lint|colored)\b/);
});

test("every MIT skill has an offline notice or an explicit source and archive exclusion", () => {
  const skills = ".agents/skills";
  const index = read(`${skills}/${notices}`);
  const exclusions = read(".gitattributes").split("\n");
  for (const dir of readdirSync(skills, { withFileTypes: true })) {
    if (!dir.isDirectory()) continue;
    const path = `${skills}/${dir.name}`;
    if (!/^license: MIT$/m.test(read(`${path}/SKILL.md`))) continue;
    if (exclusions.includes(`/${path} export-ignore`)) {
      assert.ok(index.split("## Excluded from distribution")[1]?.includes(`${path}/`), path);
      continue;
    }
    assert.ok(index.includes(`[MIT](${dir.name}/LICENSE)`), path);
    const license = read(`${path}/LICENSE`);
    assert.match(license, /Copyright[\s\S]+Permission is hereby granted[\s\S]+THE SOFTWARE IS PROVIDED/);
  }
});

test("each vendored crate has a local lock entry, patch index link and portable notice", () => {
  const text = read(notices);
  const packages = read("Cargo.lock").split("[[package]]\n");
  const index = read("docs/tech/licensing.md");
  for (const { name } of readdirSync("vendor", { withFileTypes: true }).filter(dir => dir.isDirectory())) {
    const pinned = /^version = "([^"]+)"$/m.exec(read(`vendor/${name}/Cargo.toml`))[1];
    const local = packages.find(pkg => pkg.startsWith(`name = "${name}"\nversion = "${pinned}"\n`));
    assert.ok(local && !local.includes("\nsource = "), `missing local ${name} ${pinned}`);
    assert.ok(index.includes(`](../../vendor/${name}/`), `missing patch link for ${name}`);
    assert.ok(text.includes(`${name} ${pinned}`), `missing ${name} ${pinned}`);
  }
  checkRecipient(text);
});

// Model the flat include lists used by these recipes. The CLI overrides the workspace list.
function includes(section) {
  const files = /^include = (\[[^\]]+\])/m.exec(section);
  return files && JSON.parse(files[1]);
}

for (const app of ["cli", "server"]) {
  test(`${app} archive includes a self-contained notice without the source tree`, () => {
    const dir = `apps/${app}`;
    const manifest = read(`${dir}/Cargo.toml`);
    const dist = manifest.split("[package.metadata.dist]")[1].split("\n[")[0];
    assert.match(dist, /^dist = true$/m);
    assert.match(manifest, /^version\.workspace = true$/m);
    const local = includes(dist);
    const files = local ?? includes(read("dist-workspace.toml").split("[dist]")[1].split("\n[")[0]);
    const expected = [resolve(notices)];
    if (app === "cli") expected.push(resolve("target/dist-extra/completions"), resolve("target/dist-extra/man"));
    const inputs = files.map(path => resolve(local ? dir : ".", path));
    assert.deepEqual(inputs.sort(), expected.sort(), "unexpected archive inputs");
    checkRecipient(read(notices));
  });
}

for (const recipe of ["apps/server/Dockerfile", "apps/cli/Dockerfile.connect"]) {
  test(`${recipe} ships both notices in the final image`, () => {
    const final = read(recipe).split(/^FROM /m).at(-1).split("\n");
    const filter = read(`${recipe}.dockerignore`).split("\n");
    for (const name of ["LICENSE", notices]) {
      assert.ok(filter.includes(`!${name}`), `missing build input ${name}`);
      assert.ok(final.includes(`COPY ${name} /usr/local/share/rs-pass/${name}`), `missing ${name}`);
    }
    checkRecipient(read(notices));
  });
}

test("Windows preview packs both .exe files and the offline notices", t => {
  const { root, cwd, run, stub, file } = sandbox(t);
  const job = read(".github/workflows/preview.yml").split("  binaries:\n").at(-1).split("\n  android:")[0];
  const target = /- os: windows-[^\n]+\n +target: (\S+)/.exec(job)[1];
  const artifact = /path: (.+\.tar\.gz)/.exec(job)[1].replace("${{ matrix.target }}", target);
  assert.equal(target, "x86_64-pc-windows-msvc");
  file(join(cwd, "binaries"), read("mise-tasks/preview/binaries"));
  file(join(cwd, "hosted/main.mjs"), "synthetic");
  for (const name of ["LICENSE", notices]) file(join(cwd, name), read(name));
  const binaries = ["rs-pass.exe", "rs-pass-server.exe"];
  for (const name of binaries) file(join(cwd, "markers", name), `synthetic ${name}`);
  stub("cargo", 'echo "$*" >> "$LOG"\n');
  // Only the two synthetic inputs live in markers. Never create or use a Cargo target directory.
  stub("tar", `[[ "$5" = -C && "$6" = "target/${target}/release" ]]
exec /usr/bin/tar "\${@:1:5}" markers "\${@:7}"\n`);
  const result = run("bash", ["binaries", target]);
  assert.equal(result.status, 0, result.stderr);
  assert.deepEqual(result.log, [`build --locked --release --target ${target} -p rs-pass-cli -p rs-pass-server --bins`]);
  const unpacked = join(root, "unpacked");
  mkdirSync(unpacked);
  execFileSync("/usr/bin/tar", ["-xzf", join(cwd, artifact), "-C", unpacked]);
  assert.deepEqual(readdirSync(unpacked).sort(), ["LICENSE", notices, ...binaries].sort());
  for (const name of binaries) assert.equal(read(join(unpacked, name)), `synthetic ${name}`);
  assert.equal(read(join(unpacked, "LICENSE")), read("LICENSE"));
  assert.equal(sha256(readFileSync(join(unpacked, notices))), sha256(readFileSync(notices)));
  checkRecipient(read(join(unpacked, notices)));
});
