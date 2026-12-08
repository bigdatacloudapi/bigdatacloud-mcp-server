#!/usr/bin/env node

import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { realpathSync } from "node:fs";
import { pathToFileURL } from "node:url";
import { BdcError } from "./errors.ts";
import { createServer } from "./server.ts";

async function main(): Promise<void> {
  const server = createServer();
  const transport = new StdioServerTransport();
  await server.connect(transport);
}

function entryHref(entry: string): string | undefined {
  try {
    return pathToFileURL(realpathSync(entry)).href;
  } catch {
    return undefined;
  }
}

function isDirectRun(): boolean {
  const entry = process.argv[1];
  if (!entry) return false;
  // npm's bin entry is a symlink. Compare the real file, not the link path.
  // `node dist/index` omits the extension; Node still loads dist/index.js.
  if (entryHref(entry) === import.meta.url) return true;
  if (!entry.endsWith(".js") && entryHref(`${entry}.js`) === import.meta.url) return true;
  return false;
}

if (isDirectRun()) {
  main().catch((err: unknown) => {
    const message = err instanceof BdcError || err instanceof Error ? err.message : "startup failed";
    console.error(message);
    process.exit(1);
  });
}
