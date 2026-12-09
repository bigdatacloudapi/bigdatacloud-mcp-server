import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, rmSync, symlinkSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { test } from "node:test";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";

async function expectTools(command: string, args: string[]): Promise<void> {
  const stderr: Buffer[] = [];
  const transport = new StdioClientTransport({
    command,
    args,
    stderr: "pipe",
  });
  transport.stderr?.on("data", (chunk: Buffer | string) => {
    stderr.push(typeof chunk === "string" ? Buffer.from(chunk) : chunk);
  });
  const client = new Client({ name: "bin-symlink-test", version: "0.0.0" });
  try {
    await client.connect(transport);
    const listed = await client.listTools();
    assert.equal(listed.tools.length, 26);
    assert.ok(listed.tools.some((tool) => tool.name === "ip-geolocation"));
  } catch (err) {
    const detail = Buffer.concat(stderr).toString("utf8");
    const message = err instanceof Error ? err.message : String(err);
    throw new Error(`${message}\n${detail}`);
  } finally {
    await client.close();
  }
}

test("the npm bin symlink answers initialize and tools/list", { timeout: 20_000 }, async () => {
  const compiled = spawnSync(process.execPath, ["node_modules/typescript/bin/tsc", "-p", "tsconfig.json"], {
    encoding: "utf8",
  });
  assert.equal(compiled.status, 0, `${compiled.stdout}\n${compiled.stderr}`);

  const dir = mkdtempSync(join(tmpdir(), "bdc-bin-"));
  const link = join(dir, "bigdatacloud-mcp-server");
  symlinkSync(resolve("dist/index.js"), link);

  try {
    await expectTools(process.execPath, [link]);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("node dist/index without the extension still answers tools/list", { timeout: 20_000 }, async () => {
  const compiled = spawnSync(process.execPath, ["node_modules/typescript/bin/tsc", "-p", "tsconfig.json"], {
    encoding: "utf8",
  });
  assert.equal(compiled.status, 0, `${compiled.stdout}\n${compiled.stderr}`);
  const entry = resolve("dist/index");
  assert.equal(entry.endsWith(".js"), false);
  await expectTools(process.execPath, [entry]);
});
