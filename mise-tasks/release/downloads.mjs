import { basename } from "node:path";
import { bundles } from "./desktop.mjs";

export const darwin = ["aarch64-apple-darwin", "x86_64-apple-darwin"];
export const targets = [...darwin, "x86_64-unknown-linux-gnu", "aarch64-unknown-linux-gnu", "x86_64-pc-windows-msvc"];
export const browsers = { chromium: "rs-pass-chromium.zip", safari: "rs-pass-safari-universal.zip" };
export const apks = ["rs-pass-android-universal.apk", "rs-pass-wear-os.apk"];
export const xpi = "rs-pass.xpi";

export function archive(product, target) {
  return `rs-pass-${product}-${target}.${target.includes("windows") ? "zip" : "tar.xz"}`;
}

export function repository(plan, local) {
  const repo = local ? plan.releases[0].hosting.github : null;
  const name = local ? `${repo.owner}/${repo.repo}` : process.env.GITHUB_REPOSITORY;
  if (!/^[\w-]+\/[\w-][\w.-]*$/.test(name)) throw new Error("Missing GitHub repository");
  for (const release of plan.releases) {
    const host = release.hosting.github;
    if (host.artifact_base_url !== "https://github.com" ||
        host.artifact_download_path !== `/${name}/releases/download/${plan.announcement_tag}` ||
        `${host.owner}/${host.repo}` !== name) throw new Error("Installer repository or tag mismatch");
  }
  return name;
}

export function notes(plan, files, local) {
  const tag = plan.announcement_tag;
  const repo = repository(plan, local);
  const base = `https://github.com/${repo}`;
  const download = (label, file) => {
    if (!files.includes(file)) throw new Error(`Missing download: ${file}`);
    return `[${label}](${base}/releases/download/${tag}/${file})`;
  };
  const platforms = bundles(tag.slice(1));
  const desktop = (platform, labels) => platforms[platform]
    .map((path, i) => download(labels[i], basename(path))).join(" · ");
  const lines = [
    `## Downloads · ${tag}`, "",
    `[Installation and verification](${base}/blob/${tag}/docs/product/install.md) · [Changes](${base}/blob/${tag}/docs/changelog.md)`,
    "", "| Platform | Desktop | CLI | SQLite server |", "| --- | --- | --- | --- |",
  ];
  const mac = desktop("macos-universal", ["App tar.gz", "DMG"]);
  function row(label, app, target) {
    const tool = product => !target ? "—" : download(target.includes("windows") ? "ZIP" : "tar.xz", archive(product, target));
    lines.push(`| ${label} | ${app} | ${tool("cli")} | ${tool("server")} |`);
  }
  row("macOS Apple silicon", mac, targets[0]);
  row("macOS Intel", mac, targets[1]);
  if (!local) {
    row("Windows x64", desktop("windows-x64", ["MSI"]), targets[4]);
    row("Windows ARM64", desktop("windows-arm64", ["MSI"]));
    row("Linux x64", desktop("linux-x64", ["AppImage", "DEB", "RPM"]), targets[2]);
    row("Linux ARM64", desktop("linux-arm64", ["AppImage", "DEB", "RPM"]), targets[3]);
    lines.push("", "Windows installers are unsigned. Linux builds require glibc.");
  }
  const installers = product => ["sh", ...local ? [] : ["ps1"]]
    .map(ext => download(ext === "sh" ? "Shell" : "PowerShell", `rs-pass-${product}-installer.${ext}`)).join(" · ");
  lines.push("", `**Installers** — CLI ${installers("cli")} / Server ${installers("server")}`,
    "", `**Browsers** — ${download("Firefox signed XPI", xpi)}` +
      (local ? "" : ` · ${download("Chromium ZIP", browsers.chromium)} · ${download("Safari for macOS ZIP", browsers.safari)}`));
  if (!local) {
    lines.push("", plan.announcement_is_prerelease
      ? "**Android and Wear OS** — no APKs for release candidates. Android version codes are reserved for stable builds."
      : `**Signed APKs** — ${download("Android universal", apks[0])} · ${download("Wear OS generator", apks[1])}`);
  }
  lines.push("", "iOS, iPadOS and watchOS require the App Store or an active TestFlight invitation when available.",
    "", `**Verify before installing** — ${download("SHA256SUMS", "SHA256SUMS")} · ${download("Source tar.gz", "source.tar.gz")}`,
    "", "Replace \`FILE\` with your filename. Compare the full result with its exact line in \`SHA256SUMS\`. Stop on a missing entry or mismatch.",
    "", "macOS \`shasum -a 256 FILE\` · Linux \`sha256sum FILE\` · PowerShell \`Get-FileHash -Algorithm SHA256 .\\FILE\`");
  if (!local) lines.push("", `CLI and server archives also support \`gh attestation verify FILE --repo ${repo}\`.`);
  if (plan.announcement_changelog) lines.push("", plan.announcement_changelog);
  return lines.join("\n") + "\n";
}
