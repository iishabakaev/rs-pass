import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { appendFileSync, lstatSync, readFileSync, readdirSync, renameSync, writeFileSync } from "node:fs";
import { basename, join } from "node:path";
import { isDeepStrictEqual } from "node:util";
import { bundles, hash, requireFile } from "./desktop.mjs";
import { apks, archive, browsers, darwin, notes, repository, targets, xpi } from "./downloads.mjs";
import { verifySource } from "./source.mjs";

const products = ["cli", "server"];
const manifest = "target/dist-manifest.json";
const receipt = "target/release.json";
const sha = data => createHash("sha256").update(data).digest("hex");

function json(path) {
  requireFile(path);
  return JSON.parse(readFileSync(path, "utf8"));
}

function sameFiles(actual, expected) {
  if (actual.length !== expected.length || actual.some(name => !expected.includes(name)) ||
      new Set(actual).size !== actual.length) {
    throw new Error(`Release inventory mismatch. Expected ${expected.join(", ")}`);
  }
}

function inventory(plan, tag, local) {
  const match = /^v(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-rc\.([1-9]\d*))?$/.exec(tag);
  if (!match || match[0] !== tag || plan.announcement_tag !== tag ||
      plan.announcement_is_prerelease !== Boolean(match[4]) || (match[4] && !plan.publish_prereleases)) {
    throw new Error("Release tag mismatch");
  }
  repository(plan, local);
  sameFiles(plan.releases.map(r => r.app_name), products.map(p => `rs-pass-${p}`));
  const triples = plan.ci.github.artifacts_matrix.include.flatMap(row => row.targets);
  sameFiles(triples, local ? darwin : targets);
  const archives = ["source.tar.gz"];
  const files = ["sha256.sum", "source.tar.gz", "source.tar.gz.sha256"];
  const xml = [];
  for (const release of plan.releases) {
    const name = release.app_name;
    if (`v${release.app_version}` !== tag) throw new Error("Package version mismatch");
    const own = [`${name}-installer.sh`, `${name}.cdx.xml`];
    if (!local) own.push(`${name}-installer.ps1`);
    for (const target of triples) {
      const file = archive(name.slice("rs-pass-".length), target);
      sameFiles(plan.artifacts[file].target_triples, [target]);
      archives.push(file);
      own.push(file, `${file}.sha256`);
      xml.push(`${name}-${target}.cdx.xml`);
    }
    sameFiles(release.artifacts, [...files.slice(0, 3), ...own]);
    files.push(...own);
  }
  sameFiles(Object.keys(plan.artifacts), files);
  for (const file of files) {
    const kind = file.endsWith(".sha256") ? "checksum" : file.endsWith(".xml") ? "sbom" :
      file === "sha256.sum" ? "unified-checksum" : file === "source.tar.gz" ? "source-tarball" :
        archives.includes(file) ? "executable-zip" : "installer";
    if (plan.artifacts[file].name !== file || plan.artifacts[file].kind !== kind) {
      throw new Error("Invalid dist artifact");
    }
  }
  return { triples, archives, files: [...files, ...xml] };
}

function checkChecksums(plan, paths, archives, hashes) {
  const sums = readFileSync(paths["sha256.sum"], "utf8").trimEnd().split(/\r?\n/);
  sameFiles(sums, archives.map(name => `${hashes[name]} *${name}`));
  for (const name of archives) {
    const digest = hashes[name];
    const sidecar = readFileSync(paths[`${name}.sha256`], "utf8").trimEnd();
    if (plan.artifacts[name].checksums?.sha256 !== digest || sidecar !== `${digest} *${name}`) {
      throw new Error(`Checksum mismatch for ${name}`);
    }
  }
}

async function verifyDist(plan, paths, selected, commit) {
  const hashes = {};
  for (const [name, path] of Object.entries(paths)) hashes[name] = await hash(path);
  checkChecksums(plan, paths, selected.archives, hashes);
  verifySource(paths["source.tar.gz"], plan.announcement_tag, commit);
  return hashes;
}

function materials(plan, hashes, local) {
  const sums = Object.keys(hashes).sort().map(name => `${hashes[name]} *${name}\n`).join("");
  const body = notes(plan, [...Object.keys(hashes), "SHA256SUMS"], local);
  return { sums, body };
}

async function localRelease(mode, tag, commit) {
  const plan = json(manifest);
  const selected = inventory(plan, tag, true);
  const desktop = bundles(tag.slice(1))["macos-universal"];
  const files = [...selected.files, xpi].map(name => join("target/distrib", name));
  files.push(...desktop.map(name => join("target/universal-apple-darwin/release/bundle", name)));
  const paths = Object.fromEntries(files.map(path => [basename(path), path]));
  const hashes = await verifyDist(plan, paths, selected, commit);
  const { sums, body } = materials(plan, hashes, true);
  const record = JSON.stringify({ tag, commit, manifest: await hash(manifest), hashes }, null, 2);
  if (mode === "record") {
    writeFileSync(`${receipt}.tmp`, record, { flag: "wx" });
    renameSync(`${receipt}.tmp`, receipt);
  } else {
    requireFile(receipt);
    if (readFileSync(receipt, "utf8") !== record) throw new Error("Release changed since build");
    writeFileSync("target/SHA256SUMS", sums, { flag: "wx" });
    writeFileSync("target/release-notes.md", body, { flag: "wx" });
    console.log([...files, "target/SHA256SUMS"].join("\n"));
  }
}

function groups(selected, tag, stable) {
  const xml = selected.files.filter(name => name.endsWith(".xml"));
  const global = selected.files.filter(name => !xml.includes(name) &&
    !targets.some(target => name.includes(target)));
  const groups = {
    "plan-dist-manifest": ["plan-dist-manifest.json"],
    "build-global": [...global, "global-dist-manifest.json"],
    "release-sbom": xml,
    "dist-manifest": ["dist-manifest.json"],
    "browser-chromium": [browsers.chromium],
    "browser-safari": [browsers.safari],
  };
  if (stable) groups["mobile-android"] = apks;
  for (const target of targets) {
    const files = products.flatMap(product => {
      const file = archive(product, target);
      return [file, `${file}.sha256`];
    });
    groups[`build-local-${target}`] = [...files, `${target}-dist-manifest.json`];
  }
  for (const [platform, files] of Object.entries(bundles(tag.slice(1)))) {
    groups[`desktop-${platform}`] = files.map(name => basename(name));
  }
  return groups;
}

function collect(plan, tag, dir, selected) {
  const paths = {};
  const expected = groups(selected, tag, !plan.announcement_is_prerelease);
  sameFiles(readdirSync(dir), Object.keys(expected).map(name => `artifacts-${name}`));
  for (const [name, files] of Object.entries(expected)) {
    const group = join(dir, `artifacts-${name}`);
    if (!lstatSync(group).isDirectory()) throw new Error("Invalid release artifact directory");
    sameFiles(readdirSync(group), files);
    for (const file of files) {
      const path = join(group, file);
      requireFile(path);
      if (file.endsWith("-dist-manifest.json")) {
        const granular = json(path);
        if (granular.announcement_tag !== tag ||
            (file === "plan-dist-manifest.json" && !isDeepStrictEqual(granular, plan))) {
          throw new Error("Invalid intermediate dist manifest");
        }
      } else {
        if (Object.hasOwn(paths, file)) throw new Error("Duplicate release file");
        paths[file] = path;
      }
    }
  }
  return paths;
}

function desktopHashes(version) {
  const outputs = JSON.parse(process.env.DESKTOP_HASHES);
  const platforms = bundles(version);
  sameFiles(Object.keys(outputs), Object.keys(platforms));
  const hashes = {};
  for (const [platform, files] of Object.entries(platforms)) {
    const recorded = JSON.parse(outputs[platform]);
    sameFiles(Object.keys(recorded), files.map(file => basename(file)));
    Object.assign(hashes, recorded);
  }
  return hashes;
}

async function checkWorkflow(plan, tag, dir, announce) {
  const selected = inventory(plan, tag, false);
  const paths = collect(plan, tag, dir, selected);
  const host = json(paths["dist-manifest.json"]);
  inventory(host, tag, false);
  const hashes = await verifyDist(host, paths, selected, process.env.GITHUB_SHA);
  const embedded = execFileSync("tar", ["-xOzf", paths["rs-pass.app.tar.gz"],
    "rs-pass.app/Contents/Resources/extension/firefox/rs-pass.xpi"], { maxBuffer: 64 * 1024 * 1024 });
  if (!embedded.length) throw new Error("Missing Firefox payload");
  hashes[xpi] = sha(embedded);
  const expected = announce ? JSON.parse(process.env.VERIFIED_HASHES) : {
    ...desktopHashes(tag.slice(1)), [xpi]: process.env.XPI_SHA256, [browsers.chromium]: process.env.CHROMIUM_SHA256,
    [browsers.safari]: process.env.SAFARI_SHA256,
  };
  if (announce) sameFiles(Object.keys(expected), Object.keys(hashes));
  else if (!plan.announcement_is_prerelease) {
    expected[apks[0]] = process.env.ANDROID_SHA256;
    expected[apks[1]] = process.env.WEAR_SHA256;
  }
  for (const [file, digest] of Object.entries(expected)) {
    if (!digest || hashes[file] !== digest) throw new Error(`Unverified release file: ${file}`);
  }
  if (!announce) {
    appendFileSync(process.env.GITHUB_OUTPUT, `hashes=${JSON.stringify(hashes)}\n`);
    return;
  }
  // Dist signs off on archive hashes. Bind its own manifest and the remaining
  // installers and CycloneDX reports to the jobs that actually produced them.
  const groupDigest = pattern => sha(Object.keys(hashes).filter(name => pattern.test(name)).sort()
    .map(name => `${hashes[name]}  ${name}\n`).join(""));
  if (!isDeepStrictEqual(host, JSON.parse(process.env.HOST_MANIFEST)) ||
      groupDigest(/-installer\./) !== process.env.INSTALLER_SHA256 ||
      groupDigest(/\.cdx\.xml$/) !== process.env.SBOM_SHA256) {
    throw new Error("Unverified dist build output");
  }
  const { sums, body } = materials(plan, hashes, false);
  const output = join(process.env.RUNNER_TEMP, "SHA256SUMS");
  writeFileSync(output, sums, { flag: "wx" });
  paths.SHA256SUMS = output;
  hashes.SHA256SUMS = sha(sums);
  writeFileSync(join(process.env.RUNNER_TEMP, "inventory.json"), JSON.stringify({ paths, hashes, body }), { flag: "wx" });
}

if (import.meta.main) {
  const [mode, tag, arg] = process.argv.slice(2);
  if (mode === "targets") {
    const plan = process.env.RELEASE_PLAN ? JSON.parse(process.env.RELEASE_PLAN) : json(manifest);
    console.log(inventory(plan, tag, !process.env.RELEASE_PLAN).triples.join("\n"));
  } else if (mode === "check-workflow" || mode === "announce") {
    await checkWorkflow(JSON.parse(process.env.RELEASE_PLAN), tag, arg, mode === "announce");
  } else if (mode === "record" || mode === "verify") {
    await localRelease(mode, tag, arg);
  } else {
    throw new Error("Unknown release check");
  }
}
