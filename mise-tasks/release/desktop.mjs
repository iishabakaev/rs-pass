import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { appendFileSync, copyFileSync, createReadStream, lstatSync, mkdtempSync, readFileSync } from "node:fs";
import { basename, dirname, join } from "node:path";

// Matches the five Tauri jobs and the filenames in docs/product/install.md.
export function bundles(version) {
  return {
    "macos-universal": ["macos/rs-pass.app.tar.gz", `dmg/rs-pass_${version}_universal.dmg`],
    "linux-x64": [`appimage/rs-pass_${version}_amd64.AppImage`, `deb/rs-pass_${version}_amd64.deb`,
      `rpm/rs-pass-${version}-1.x86_64.rpm`],
    "linux-arm64": [`appimage/rs-pass_${version}_aarch64.AppImage`, `deb/rs-pass_${version}_arm64.deb`,
      `rpm/rs-pass-${version}-1.aarch64.rpm`],
    "windows-x64": [`msi/rs-pass_${version}_x64_en-US.msi`],
    "windows-arm64": [`msi/rs-pass_${version}_arm64_en-US.msi`],
  };
}

export function requireFile(path) {
  for (let parent = dirname(path); parent !== dirname(parent); parent = dirname(parent)) {
    if (!lstatSync(parent).isDirectory()) throw new Error("Unexpected link in release path");
  }
  const stat = lstatSync(path);
  if (!stat.isFile() || !stat.size || stat.nlink !== 1 ||
      (process.platform !== "win32" && (stat.mode & 0o7002))) throw new Error("Invalid release file");
}

export async function hash(path) {
  requireFile(path);
  const digest = createHash("sha256");
  for await (const chunk of createReadStream(path)) digest.update(chunk);
  return digest.digest("hex");
}

if (import.meta.main) {
  const { TAURI_TARGET, RELEASE_TAG, GITHUB_OUTPUT, DESKTOP_ARTIFACT } = process.env;
  const { version } = JSON.parse(readFileSync("apps/desktop/src-tauri/tauri.conf.json", "utf8"));
  if (RELEASE_TAG && RELEASE_TAG !== `v${version}`) throw new Error("Desktop tag mismatch");
  const dir = join("target", TAURI_TARGET || "", "release", "bundle");
  const files = bundles(version)[DESKTOP_ARTIFACT].map(name => join(dir, name));
  if (DESKTOP_ARTIFACT === "macos-universal") {
    const app = join(dir, "macos", "rs-pass.app");
    if (!lstatSync(app).isDirectory()) throw new Error("Missing macOS app");
    const host = join(app, "Contents/MacOS/rs-pass-native-host");
    requireFile(host);
    if (!(lstatSync(host).mode & 0o111)) throw new Error("Native host is not executable");
    if (RELEASE_TAG) {
      execFileSync("lipo", [host, "-verify_arch", "arm64", "x86_64"]);
      const binary = execFileSync("plutil", ["-extract", "CFBundleExecutable", "raw",
        join(app, "Contents/Info.plist")], { encoding: "utf8" }).trim();
      if (!["rs-pass", "rs-pass-desktop"].includes(binary)) throw new Error("Unexpected desktop binary");
      execFileSync("lipo", [join(app, "Contents/MacOS", binary), "-verify_arch", "arm64", "x86_64"]);
      execFileSync("codesign", ["--verify", "--deep", "--strict", "--all-architectures", app]);
      for (const target of [app, files[1]]) execFileSync("xcrun", ["stapler", "validate", target]);
      execFileSync("cmp", ["target/extension/firefox/rs-pass.xpi",
        join(app, "Contents/Resources/extension/firefox/rs-pass.xpi")]);
    }
    execFileSync("tar", ["-czf", files[0], "-C", join(dir, "macos"), "rs-pass.app"]);
  }
  files.forEach(requireFile);
  // upload-artifact preserves subdirectories under the common ancestor.
  const staging = mkdtempSync("target/desktop-assets-");
  const hashes = {};
  for (const file of files) {
    copyFileSync(file, join(staging, basename(file)));
    if (RELEASE_TAG) hashes[basename(file)] = await hash(file);
  }
  if (RELEASE_TAG) appendFileSync(GITHUB_OUTPUT, `${DESKTOP_ARTIFACT}=${JSON.stringify(hashes)}\n`);
  appendFileSync(GITHUB_OUTPUT, `path=${staging}\n`);
}
