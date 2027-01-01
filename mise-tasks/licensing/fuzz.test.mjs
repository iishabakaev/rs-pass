import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { appendFileSync, cpSync, lstatSync, readFileSync, readdirSync, realpathSync } from "node:fs";
import { join } from "node:path";
import { test } from "node:test";
import { sandbox } from "../e2e/tests/sandbox.mjs";

const engine = { name: "libfuzzer-sys", version: "0.4.13-rs-pass.1" };
const vendor = "fuzz/vendor/libfuzzer-sys";
const linker = "fuzz/build.rs";
const manifest = ["--manifest-path", "fuzz/Cargo.toml"];
const auditPattern = /^\[\[audits\.libfuzzer-sys\]\]\n(?:[^\n]+\n)+\n/gm;
const read = path => readFileSync(path, "utf8").replaceAll("\r\n", "\n");
const sha256 = bytes => createHash("sha256").update(bytes).digest("hex");

function sources(root, path) {
  const file = join(root, path);
  const stat = lstatSync(file);
  if (stat.isDirectory()) return readdirSync(file).flatMap(name => sources(root, `${path}/${name}`));
  assert.ok(stat.isFile() && stat.size && !(stat.mode & 0o111), `unexpected source type or mode: ${path}`);
  return [path];
}

function verifySources(root, record) {
  const files = [...sources(root, vendor), ...sources(root, linker)].sort();
  const digest = sha256(files.map(path => `${sha256(readFileSync(join(root, path)))}  ${path}\n`).join(""));
  assert.ok(record.includes(`Tree SHA-256 ${digest}.`), `review changed libFuzzer sources: ${digest}`);
}

test("the selected libFuzzer sources and linker script match the local audit", t => {
  const audits = read("supply-chain/audits.toml");
  const record = audits.match(auditPattern);
  assert.equal(record?.length, 1, "expected one local libfuzzer-sys audit");
  assert.ok(record[0].includes(`version = "${engine.version}"\n`));
  assert.match(record[0], /^criteria = "safe-to-deploy"$/m);
  assert.match(record[0], /^importable = false$/m);
  verifySources(".", record[0]);
  const { cwd } = sandbox(t);
  cpSync(vendor, join(cwd, vendor), { recursive: true });
  cpSync(linker, join(cwd, linker));
  appendFileSync(join(cwd, vendor, "libfuzzer/FuzzerMain.cpp"), "\n");
  assert.throws(() => verifySources(cwd, record[0]), /review changed libFuzzer sources/);

  // Resolve the complete graph, including foreign targets on a cold builder, before frozen vet.
  const metadata = JSON.parse(execFileSync("cargo", [
    "metadata", ...manifest, "--locked", "--all-features", "--format-version", "1",
  ], { maxBuffer: 16 * 1024 * 1024 }));
  const packages = metadata.packages.filter(pkg => pkg.name === engine.name);
  assert.equal(packages.length, 1);
  const [pkg] = packages;
  assert.equal(pkg.version, engine.version);
  assert.equal(pkg.source, null);
  assert.deepEqual(pkg.publish, []);
  assert.equal(realpathSync(pkg.manifest_path), realpathSync(`${vendor}/Cargo.toml`));
  const root = metadata.resolve.nodes.find(node => node.id === metadata.resolve.root);
  assert.ok(root.dependencies.includes(pkg.id), "missing direct libfuzzer-sys dependency");
  const harness = metadata.packages.find(pkg => pkg.id === root.id);
  const build = harness.targets.find(target => target.kind.includes("custom-build"));
  assert.equal(realpathSync(build.src_path), realpathSync(linker));
});

test("fuzz vet requires the exact private libFuzzer audit", t => {
  const { cwd, file } = sandbox(t);
  // An unused audit-as-crates-io policy breaks unlocked vet in the product workspace.
  // Insert the fuzz-only policy in cargo-vet's canonical order without touching the store.
  const sections = read("supply-chain/config.toml").split("\n\n");
  const policy = "[policy.libfuzzer-sys]";
  const next = sections.findIndex(s => (s.startsWith("[policy.") && s > policy) || s.startsWith("[[exemptions."));
  assert.ok(next >= 0);
  sections.splice(next, 0, `${policy}\naudit-as-crates-io = true`);
  file(join(cwd, "config.toml"), sections.join("\n\n"));
  file(join(cwd, "imports.lock"), read("supply-chain/imports.lock"));
  const audits = read("supply-chain/audits.toml");
  const args = ["vet", ...manifest, "--store-path", cwd, "--locked", "--frozen", "--output-format=json"];
  file(join(cwd, "audits.toml"), audits);
  const result = spawnSync("cargo", args, { encoding: "utf8" });
  if (result.error) throw result.error;
  assert.equal(result.status, 0, result.stderr || result.stdout);
  const { vetted_fully } = JSON.parse(result.stdout);
  assert.deepEqual(vetted_fully.filter(pkg => pkg.name === engine.name), [engine]);

  file(join(cwd, "audits.toml"), audits.replace(auditPattern, ""));
  const missing = spawnSync("cargo", args, { encoding: "utf8" });
  if (missing.error) throw missing.error;
  assert.notEqual(missing.status, 0, "vet accepted an unaudited path dependency");
  assert.deepEqual(JSON.parse(missing.stdout).failures, [{ ...engine, missing_criteria: ["safe-to-deploy"] }]);
});
