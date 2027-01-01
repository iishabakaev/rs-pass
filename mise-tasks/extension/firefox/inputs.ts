import { lstatSync, readdirSync } from "node:fs";
import { join } from "node:path";

// The same list drives WXT and the check immediately before web-ext. Keep glob syntax
// out of every path, including names under the recursively included source directories.
const files = [
  "extension/lingui.config.ts",
  "extension/playwright.config.ts",
  "extension/test-setup.ts",
  "extension/vitest.config.ts",
  "extension/wxt.config.ts",
  "extension/package.json",
  "extension/tsconfig.json",
  "ui/package.json",
  "ui/tsconfig.json",
  "ui/vite.config.ts",
  "ui/lingui.config.ts",
  "package.json",
  "pnpm-lock.yaml",
  "pnpm-workspace.yaml",
  "Cargo.toml",
  "LICENSE",
  "THIRD_PARTY_NOTICES.md",
  "docs/tech/firefox-signing.md",
  "mise-tasks/extension/firefox/inputs.ts",
];
const trees = ["extension/entrypoints", "extension/features", "extension/lib",
  "extension/locales", "extension/public", "ui/src"];
const source = /^[$a-zA-Z0-9_-]+(?:\.(?:content|d|edit|gen|index|test|spec))?\.(?:ts|tsx|css|html|po)$/;
const asset = /^(?:_locales\/(?:en|ru)\/messages\.json|(?:icon|toolbar)\/\d+x\d+\.png)$/;
const output = /^(?:manifest\.json|background\.js|(?:popup|options)\.html|(?:assets|chunks|content-scripts)\/[a-zA-Z0-9_-]+\.(?:js|css))$/;

function unsafe(): never {
  throw new Error("Unsafe browser packaging input");
}

// realpath alone misses links that resolve back into the expected directory.
export function checkPath(root: string, name: string, optional = false) {
  let path = root;
  const parts = name.split("/");
  for (const [i, part] of parts.entries()) {
    path = join(path, part);
    const stat = lstatSync(path, { throwIfNoEntry: false });
    if (!stat && optional) return;
    if (!stat || (i < parts.length - 1 ? !stat.isDirectory() : !stat.isFile() || stat.nlink !== 1)) {
      unsafe();
    }
  }
}

function tree(root: string, dir: string, valid: (name: string) => boolean): string[] {
  const result: string[] = [];
  function visit(prefix: string) {
    const path = join(root, dir, prefix);
    if (!lstatSync(path).isDirectory()) unsafe();
    for (const entry of readdirSync(path, { withFileTypes: true })) {
      const name = prefix + entry.name;
      if (entry.isDirectory()) {
        if (!/^[$a-zA-Z0-9_-]+$/.test(entry.name) || /^(hosted|node_modules)$/i.test(entry.name)) unsafe();
        visit(name + "/");
      } else {
        if (!entry.isFile() || !valid(name)) unsafe();
        checkPath(root, dir + "/" + name);
        result.push(name);
      }
    }
  }
  visit("");
  return result;
}

export function sourceFiles(root: string) {
  for (const name of files) checkPath(root, name);
  const result = [...files];
  for (const dir of trees) {
    const names = tree(root, dir, (name) =>
      dir === "extension/public" ? asset.test(name) : source.test(name.slice(name.lastIndexOf("/") + 1)),
    );
    for (const name of names) {
      if (!/\.(?:test|spec)\.tsx?$/.test(name)) result.push(dir + "/" + name);
    }
  }
  return result.sort();
}

export function payloadFiles(root: string, dir: string) {
  const names = tree(root, dir, (name) => output.test(name) || asset.test(name));
  if (!names.includes("manifest.json")) unsafe();
  return names.sort();
}
