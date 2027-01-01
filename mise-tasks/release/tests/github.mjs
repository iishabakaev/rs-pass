// Filesystem-only gh replacement. Reject every command outside the draft protocol.
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { appendFileSync, copyFileSync, existsSync, mkdirSync, readFileSync, readdirSync, renameSync, writeFileSync } from "node:fs";
import { basename, join } from "node:path";

const { GITHUB_REF_NAME: tag, GITHUB_SHA: commit, GITHUB_REPOSITORY: repo, FAULT, LOG } = process.env;
const [cmd, method, ...args] = process.argv.slice(2);
const api = `repos/${repo}`;
appendFileSync(LOG, process.argv.slice(2).join(" ") + "\n");
function assets() {
  const files = readdirSync("draft").map((name, id) => {
    const data = readFileSync(join("draft", name));
    const digest = "sha256:" + createHash("sha256").update(data).digest("hex");
    return { id: id + 1, name, size: data.length, digest, state: "uploaded" };
  });
  if (FAULT === "duplicate") files.push(files[0]);
  if (FAULT === "starter") files[0].state = "starter";
  if (FAULT === "no-digest") files[0].digest = null;
  return files;
}
if (cmd === "api" && method === `${api}/commits/tags/${tag}`) {
  assert.equal(process.env.GH_REPO, repo);
  console.log(FAULT === "moved" || (FAULT === "late-move" && existsSync("draft/SHA256SUMS")) ? "changed" : commit);
} else if (cmd === "api" && method === "--paginate") {
  if (FAULT === "offline") process.exit(1);
  if (FAULT === "empty") process.exit(0);
  if (args[0] === `${api}/releases/17/assets?per_page=100`) {
    const list = assets();
    console.log(JSON.stringify(list.slice(0, 3)));
    console.log(JSON.stringify(list.slice(3)));
  } else {
    assert.equal(args[0], `${api}/releases?per_page=100`);
    const draft = { id: 17, tag_name: tag, draft: !existsSync("visible"), target_commitish: commit,
      body: FAULT === "edited" || (FAULT === "late-edit" && readFileSync(LOG, "utf8").includes("release download "))
        ? "private note" : "Release checks pending." };
    if (FAULT === "wrong-commit") draft.target_commitish = "other";
    console.log(JSON.stringify(existsSync("draft") || existsSync("visible") ? [draft] : []));
  }
} else if (cmd === "release" && method === "create") {
  assert.deepEqual(args.slice(0, 5), [tag, "--draft", "--verify-tag", "--target", commit]);
  mkdirSync("draft");
} else if (cmd === "release" && method === "download") {
  assert.deepEqual(args.slice(0, 4), [tag, "--pattern", "rs-pass.xpi", "--dir"]);
  mkdirSync(args[4], { recursive: true });
  copyFileSync("draft/rs-pass.xpi", join(args[4], "rs-pass.xpi"));
} else if (cmd === "release" && method === "upload") {
  assert.equal(args.shift(), tag);
  for (const path of args) {
    const dest = join("draft", basename(path));
    assert.ok(!existsSync(dest));
    if (FAULT === "missing" && dest === "draft/SHA256SUMS") continue;
    copyFileSync(path, dest);
    if (FAULT === "partial") process.exit(1);
    if (FAULT === "replace") writeFileSync(dest, "changed");
  }
} else if (cmd === "api" && method === "--method") {
  assert.deepEqual(args.slice(0, 3), ["PATCH", `${api}/releases/17`, "--input"]);
  const payload = JSON.parse(readFileSync(args[3]));
  assert.equal(payload.draft, false);
  assert.equal(payload.prerelease, tag.includes("-rc."));
  writeFileSync("notes.md", payload.body);
  renameSync("draft", "visible");
} else throw new Error("Unexpected gh request");
