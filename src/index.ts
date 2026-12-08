#!/usr/bin/env node

import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { pathToFileURL } from "node:url";
import { BdcError } from "./errors.ts";
import { createServer } from "./server.ts";

async function main(): Promise<void> {
  const server = createServer();
  const transport = new StdioServerTransport();
  await server.connect(transport);
}

function isDirectRun(): boolean {
  const entry = process.argv[1];
  if (!entry) return false;
  return import.meta.url === pathToFileURL(entry).href;
}

if (isDirectRun()) {
  main().catch((err: unknown) => {
    const message = err instanceof BdcError || err instanceof Error ? err.message : "startup failed";
    console.error(message);
    process.exit(1);
  });
}
