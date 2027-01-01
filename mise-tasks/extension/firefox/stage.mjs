import { execFileSync } from "node:child_process";
import { copyFileSync, mkdirSync, readFileSync, readdirSync } from "node:fs";
import { dirname, join } from "node:path";
import { checkPath, payloadFiles, sourceFiles } from "./inputs.ts";

const root = process.env.MISE_PROJECT_ROOT;
const metadata = "mise-tasks/extension/firefox/amo-metadata.json";
const output = "extension/.output/firefox-mv3";

function approvedSources() {
  const files = sourceFiles(root);
  checkPath(root, metadata);
  checkPath(root, output + "/rs-pass.xpi", true);
  checkPath(root, "target/extension/firefox/rs-pass.xpi", true);
  if (readdirSync(join(root, "extension")).some(name => /^\.env(?:\.|$)/i.test(name))) {
    throw new Error("Use a clean extension directory for signing");
  }
  // Even a normally named source file may be a private local addition or a changed tracked file.
  const inputs = ["--", ...files, metadata];
  const options = { cwd: root, stdio: "ignore" };
  try {
    execFileSync("git", ["ls-files", "--error-unmatch", ...inputs], options);
    execFileSync("git", ["diff", "--quiet", "--no-ext-diff", "HEAD", ...inputs], options);
  } catch {
    throw new Error("Firefox signing requires clean, tracked sources and AMO metadata");
  }
  return files;
}

// WXT writes sorted, unmodified files. Check its actual output before passing anything to Mozilla.
function checkZip(zip, base, names) {
  const expected = Buffer.concat(names.map(name => readFileSync(join(base, name))));
  const options = { maxBuffer: Math.max(expected.length, 1024 * 1024), stdio: ["ignore", "pipe", "ignore"] };
  try {
    const members = execFileSync("unzip", ["-Z", "-1", zip], options);
    if (members.toString() !== names.join("\n") + "\n") throw new Error();
    if (!expected.equals(execFileSync("unzip", ["-p", zip], options))) throw new Error();
  } catch {
    throw new Error("Firefox ZIP differs from the checked file list or contents");
  }
}

const [version, staging] = process.argv.slice(2);
const sources = approvedSources();
if (version) {
  const prefix = "extension/.output/rs-pass-" + version;
  const archive = prefix + "-sources.zip";
  const extension = prefix + "-firefox.zip";
  checkPath(root, archive);
  checkPath(root, extension);
  const files = payloadFiles(root, output);
  const source = join(staging, "source");
  for (const name of files) {
    const path = join(source, name);
    mkdirSync(dirname(path), { recursive: true });
    copyFileSync(join(root, output, name), path);
  }
  copyFileSync(join(root, metadata), join(staging, "amo-metadata.json"));
  const review = join(staging, "rs-pass-" + version + "-sources.zip");
  copyFileSync(join(root, archive), review);
  checkZip(review, root, sources);
  checkZip(join(root, extension), source, files);
}
