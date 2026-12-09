import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdtempSync, readdirSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { EXAMPLE_IP } from "../src/examples.ts";

function dotted(parts: number[]): string {
  return parts.join(".");
}

const LITERAL_BANNED = [dotted([8, 8, 8, 8]), dotted([1, 1, 1, 1])];

// Checked tokens are stored as SHA-256 hex digests.
const BANNED_DIGEST = "4fc492f8e0b42c2b1f908d57ebfe039bd8747150889fd13e6ee58c9db403667c";
const IP_TOKEN = /(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?!\d)/g;

function digest(token: string): string {
  return createHash("sha256").update(token).digest("hex");
}

function hasBannedDigest(text: string): boolean {
  for (const match of text.matchAll(IP_TOKEN)) {
    const parts = match[0].split(".");
    for (let n = 1; n <= parts.length; n += 1) {
      if (digest(parts.slice(0, n).join(".")) === BANNED_DIGEST) return true;
    }
  }
  return false;
}

function filesUnder(dir: string): string[] {
  const found: string[] = [];
  for (const name of readdirSync(dir)) {
    if (name === "node_modules" || name === "dist" || name === ".git") continue;
    const path = join(dir, name);
    if (statSync(path).isDirectory()) found.push(...filesUnder(path));
    else found.push(path);
  }
  return found;
}

test("docs use the example IP and no banned address", () => {
  const readme = readFileSync("README.md", "utf8");
  assert.ok(readme.includes(EXAMPLE_IP));
  assert.match(readme, /BIGDATACLOUD_API_KEY/);
  assert.match(readme, /x-bdc-key/);
  const roots = ["README.md", "CHANGELOG.md", "smithery.yaml", "src", "tests"];
  for (const root of roots) {
    const paths = statSync(root).isDirectory() ? filesUnder(root) : [root];
    for (const path of paths) {
      if (path.endsWith("docs.test.ts")) continue;
      const text = readFileSync(path, "utf8");
      for (const ip of LITERAL_BANNED) {
        assert.equal(text.includes(ip), false, `${ip} in ${path}`);
      }
      assert.equal(hasBannedDigest(text), false, path);
      assert.equal(text.includes("?key="), false, path);
      assert.equal(text.includes("&key="), false, path);
    }
  }
});

const COVERAGE = [
  "scripts/sdk_coverage_check.py",
  "--manifest",
  "endpoints.json",
  "--src",
  "src",
  "--docs",
  "README.md",
  "--docs",
  "tests",
  "--docs",
  "CHANGELOG.md",
  "--passthrough",
];

test("coverage check reports zero failures", () => {
  const result = spawnSync("python3", COVERAGE, { encoding: "utf8" });
  assert.equal(result.status, 0, `${result.stdout}\n${result.stderr}`);
  assert.match(result.stdout, /26 endpoints checked, 0 failure\(s\)/);
});

test("coverage check fails on a non-public path literal", () => {
  const dir = mkdtempSync(join(tmpdir(), "bdc-cov-"));
  const file = join(dir, "sample.md");
  const slug = ["not", "a", "public", "endpoint"].join("-");
  writeFileSync(file, `Request /data/${slug} here.\n`);
  const result = spawnSync(
    "python3",
    [
      "scripts/sdk_coverage_check.py",
      "--manifest",
      "endpoints.json",
      "--src",
      "src",
      "--docs",
      file,
      "--passthrough",
    ],
    { encoding: "utf8" },
  );
  try {
    assert.notEqual(result.status, 0, result.stdout);
    assert.match(result.stdout, new RegExp(`non-public path literal /data/${slug}`));
    assert.match(result.stdout, /26 endpoints checked, [1-9]/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
