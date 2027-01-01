import { createHash } from "node:crypto";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";

export function plan(dir, targets, source = "source", version = "2.0.0") {
  mkdirSync(dir, { recursive: true });
  const artifacts = {};
  const sums = [];
  const file = (name, kind, value) => {
    artifacts[name] = { name, kind };
    if (value) writeFileSync(join(dir, name), value);
  };
  const archive = (name, target) => {
    const data = target ? name : source;
    const sha256 = createHash("sha256").update(data).digest("hex");
    file(name, target ? "executable-zip" : "source-tarball", data);
    if (target) artifacts[name].target_triples = [target];
    artifacts[name].checksums = { sha256 };
    const sum = `${sha256} *${name}\n`;
    sums.push(sum);
    file(`${name}.sha256`, "checksum", sum);
  };
  archive("source.tar.gz");
  const releases = ["rs-pass-cli", "rs-pass-server"].map(name => {
    file(`${name}-installer.sh`, "installer", "install");
    if (targets.some(t => t.includes("windows"))) file(`${name}-installer.ps1`, "installer", "win");
    file(`${name}.cdx.xml`, "sbom");
    for (const target of targets) {
      archive(`${name}-${target}.${target.includes("windows") ? "zip" : "tar.xz"}`, target);
    }
    return {
      app_name: name, app_version: version,
      artifacts: ["sha256.sum", "source.tar.gz", "source.tar.gz.sha256",
        ...Object.keys(artifacts).filter(file => file.startsWith(name))],
      hosting: { github: { owner: "example", repo: "project", artifact_base_url: "https://github.com",
        artifact_download_path: `/example/project/releases/download/v${version}` } },
    };
  });
  file("sha256.sum", "unified-checksum", sums.join(""));
  return {
    announcement_tag: `v${version}`, announcement_title: "fixture", announcement_github_body: "notes",
    announcement_is_prerelease: version.includes("-rc."), publish_prereleases: true,
    releases, artifacts,
    ci: { github: { artifacts_matrix: { include: targets.map(t => ({ targets: [t] })) } } },
  };
}

if (import.meta.main) {
  console.log(JSON.stringify(plan("target/distrib", ["aarch64-apple-darwin", "x86_64-apple-darwin"],
    readFileSync("source.tar.gz"))));
}
