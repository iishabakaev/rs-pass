import { isUtf8 } from "node:buffer";
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";

const signatureFixture = "crates/crypto/src/signature_v2/rfc10073-s-with-context.bin";
const signatureSources = ["crates/crypto/src/signature_v2.rs", "crates/crypto/src/signature_v2/tests.rs", signatureFixture];

// The public root must use the reviewed, history-free copy of the frozen fixture.
const pinned = new Map([
  ["apps/server/tests/fixtures/sqlite-v4/server.sqlite3", "64a7a110d87d17a69893e1cb37ace9f1eb022b1887eb1843affaa77d2ac90f01"],
  ["apps/server/tests/fixtures/sqlite-v4/server.sqlite3-wal", "91627c4917c7d20e3d0dad8c4938b76c747cf17ad5eb45d196bf4c4a54385fcd"],
  ["crates/import-export/tests/fixtures/keepass/legacy.kdb", "206b65c67c9204b47cbd4234e4c8d077a1fdcebaf864906cd3eefd890355f274"],
  ["crates/import-export/tests/fixtures/keepass/version-3.kdbx", "0909889e838988f57bea9ed33ecf244c1fb40c6efb2ba2224592659c749b884a"],
  ["crates/import-export/tests/fixtures/keepass/version-4.kdbx", "9e54a163185cc03e27fe1a5003d3c638195cf962dba0b67e0f0e28af3296833e"],
  ["crates/crypto/src/share/go-activity.bin", "40e81461a38252bccfdc495051a977ce644052a5697eaeaff181e909f87e3f4c"],
  ["crates/crypto/src/share/go-emergency.bin", "e64e84656c8687e2844897ef9600e3b6f79c2a6cd225b0a52c10088d3294acee"],
  ["crates/crypto/src/share/go-file.bin", "fa0592816c33f3c221ad112af046f1c7b1f3b4fd8f15177e163e9cd19455d2a4"],
  ["crates/crypto/src/share/go-vault.bin", "81b94bd866760e8c3179cba2a781101547a3e84df25ba5b30cedbb59b38c6b4d"],
  ["crates/crypto/src/share/xwing-input.bin", "867ce7f1ef4760ca10cbb1999415acb025804a96e92e13ffad7d82b68b988b7c"],
  [signatureFixture, "392f002608faab90bac3d0f0aa5f5bdf57df244464225a4af3b59b5b68f51187"],
  ["crates/vault/tests/fixtures/v0.1.0/vault.rspass", "8a11a75f045d70400be4f41f8ec1dfa0380bffa7d69eaf8b40cb42261ff494d8"],
  ["crates/vault/tests/fixtures/v0.1.0/sync/9f7ec55d-996c-435f-ba2e-66fa1ed31f62/vault.join",
    "260eb8916627b571e057fe1031fb33c622b50d7b2284a75e6f0f276dd959e752"],
  ["crates/vault/tests/fixtures/v0.1.0/sync/9f7ec55d-996c-435f-ba2e-66fa1ed31f62/devices/083dd078-fb7b-485a-8104-d97e1572b854.log",
    "9bfa99ec7c97c4c57df5e13175d6297101fe373150cdd2594144d4bd74b70069"],
  ["apps/desktop/src-tauri/gen/android/gradle/wrapper/gradle-wrapper.jar", "497c8c2a7e5031f6aa847f88104aa80a93532ec32ee17bdb8d1d2f67a194a9c7"],
  ["sdk/python/tests/fixtures/test-only-key.pem", "0cae2a0dc34bd76a5580361af09a3171e1558278dbcdfcce6ac9bd8d79834019"],
  ["sdk/python/tests/fixtures/test-ca.pem", "4bc700a015ebd1616109952917fc656b3c6fd08f8b08842cccd7d20184f21536"],
  ["sdk/python/tests/fixtures/test-server.pem", "f65f88e73f5eb5a8b9ddf795b51d2e8e253d0283444b08c7043a663bbb8d6964"],
  ["sdk/python/tests/fixtures/test-wrong-host.pem", "cf659ceeea3ea14ac8b9b31c199312d9ffe39a77972e87dea8e6fce49beb07ef"],
]);
const limit = { maxBuffer: 128 * 1024 * 1024 };
const git = (...args) => execFileSync("git", args, limit);
const sha = bytes => createHash("sha256").update(bytes).digest("hex");

// Inspect the committed bytes, including files with misleading extensions.
// One cat-file process keeps this check cheap on a full workspace.
function checkBlobs(entries) {
  const input = [...entries.values()].map(({ oid }) => oid + "\n").join("");
  const output = execFileSync("git", ["cat-file", "--batch"], { input, ...limit });
  const icons = new Map();
  let pos = 0;
  for (const [path, { mode, oid, size }] of entries) {
    const header = Buffer.from(`${oid} blob ${size}\n`);
    if (!output.subarray(pos, pos + header.length).equals(header)) throw new Error("Unexpected Git object");
    const start = pos + header.length;
    const bytes = output.subarray(start, start + size);
    pos = start + size + 1;
    if (output[pos - 1] !== 10 || (mode === "100755" && bytes.toString("utf8", 0, 2) !== "#!")) {
      throw new Error("Unexpected executable or incomplete Git object");
    }
    if (/\.(png|ico|icns)$/.test(path)) {
      icons.set(path, sha(bytes));
    } else if (pinned.has(path) ? sha(bytes) !== pinned.get(path) : bytes.includes(0) || !isUtf8(bytes)) {
      throw new Error("Unreviewed source fixture or binary");
    }
    if (path === "THIRD_PARTY_NOTICES.md" && entries.has(signatureFixture)) {
      // Pin the attribution and terms for the extracted RFC data independently of other notices.
      const notice = bytes.toString().replaceAll("\r\n", "\n").split("### IETF RFC 10073 test vector\n")[1]?.split("\n### ")[0];
      if (!notice || sha(notice.trim()) !== "5ccaff24814cd91c69a5020f8b8a9e40755369bdd9d81ca7688f5fb9d58917a1") {
        throw new Error("Missing IETF terms for the signature fixture");
      }
    }
  }
  // SHA-256 of the sorted SHA256SUMS lines for the approved app icons.
  const digest = sha([...icons.keys()].sort().map(path => `${icons.get(path)} *${path}\n`).join(""));
  if (icons.size && digest !== "fbaa22032e7ed943dfede61a7f124c79bb278887f60d6b6077113fe268686041") {
    throw new Error("Unreviewed source icons");
  }
}

function checkPath(path) {
  if (!/^[\w. +@$/-]+$/.test(path) || path.split("/").some(part => !part || /[. ]$/.test(part)) ||
      /(?:^|\/)(?:hosted|\.git|\.gitmodules|\.claude|\.appstoreconnect|\.fastlane|\.ssh|\.gnupg|node_modules|\.env(?:\..*)?|\.envrc|\.npmrc|\.?mise\.local\.toml|id_rsa|id_ed25519|(?:key|keystore|local)\.properties|\.netrc|\.aws|\.config|\.kube)(?:\/|$)/i.test(path) ||
      /(?:^|\/)\.agents\/skills\/vercel-(?:composition-patterns|react-best-practices)(?:\/|$)/i.test(path) ||
      (!pinned.has(path) && /\.(?:pem|p8|p12|pfx|mobileprovision|provisionprofile|jks|keystore|key|rspass|sqlite3?(?:-wal|-shm)?|db|kdbx?|bin|jar|aab|apk|ipa|exe|dll|so|dylib|dmg|msi|appimage|deb|rpm|zip|tgz|gz|xz)(?:\.|\/|$)/i.test(path))) {
    throw new Error("Excluded file in source archive");
  }
}

function tree(commit) {
  if (!/^[0-9a-f]{40}$/.test(commit)) throw new Error("Expected the release commit");
  const entries = new Map();
  for (const record of git("ls-tree", "-rlz", "--full-tree", commit).toString().split("\0")) {
    if (!record) continue;
    const match = /^(100644|100755|120000) blob ([a-f0-9]+) +([1-9]\d*)\t(.+)$/.exec(record);
    if (!match) throw new Error("Unexpected or empty file in release tree");
    const [, mode, oid, size, path] = match;
    if (path === ".claude/skills" && mode === "120000" &&
        git("cat-file", "blob", oid).toString() === "../.agents/skills") continue;
    checkPath(path);
    if (mode === "120000" || (mode === "100755" &&
        !/^(?:mise-tasks\/|apps\/desktop\/(?:e2e\/entrypoint\.sh$|src-tauri\/gen\/android\/gradlew$))/.test(path))) {
      throw new Error("Unexpected symlink or executable in release tree");
    }
    entries.set(path, { mode, oid, size: Number(size) });
  }
  if (!entries.size) throw new Error("Missing release tree");
  checkBlobs(entries);
  if (signatureSources.some(path => entries.has(path))) {
    for (const path of [...signatureSources, "THIRD_PARTY_NOTICES.md", "mise-tasks/licensing/notices.test.mjs"]) {
      if (!entries.has(path)) throw new Error(`Incomplete signature sources: ${path}`);
    }
  }
  return entries;
}

export function verifySource(archive, tag, commit) {
  const entries = tree(commit);
  // These checkout instructions must stay export-ignored even if attributes change.
  entries.delete("AGENTS.md");
  entries.delete("CLAUDE.md");
  // dist 0.33 creates this shared file once per product. Compare the entire
  // compressed stream, including PAX paths, link types, modes and trailing data.
  const bytes = readFileSync(archive);
  for (const product of ["rs-pass-server", "rs-pass-cli"]) {
    const prefix = `${product}-${tag.slice(1)}/`;
    const exported = git("-c", "tar.umask=0002", "archive", commit, "--format=tar.gz", "--prefix", prefix);
    if (!bytes.equals(exported)) continue;
    const seen = new Set();
    for (const member of execFileSync("tar", ["-tzf", archive], limit).toString().trimEnd().split("\n")) {
      if (!member.startsWith(prefix)) throw new Error("Wrong source prefix");
      const path = member.slice(prefix.length);
      if (path.endsWith("/") || !path) continue;
      if (!entries.has(path) || seen.has(path.toLowerCase())) throw new Error("Unexpected source member");
      seen.add(path.toLowerCase());
    }
    for (const path of entries.keys()) {
      if (!seen.has(path.toLowerCase())) throw new Error("Missing release source");
    }
    return;
  }
  throw new Error("Source archive differs from the tagged Git export");
}

if (import.meta.main) tree(process.env.GITHUB_SHA);
