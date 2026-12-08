import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";
import { DEPRECATED_ALIASES, mapAliasArgs } from "./aliases.ts";
import type { CatalogueEndpoint, CatalogueParam } from "./catalogue.ts";
import { ENDPOINTS } from "./catalogue.generated.ts";
import { BdcError } from "./errors.ts";
import { hazardFieldSummary } from "./hazard.ts";
import { BdcClient, type BdcClientOptions } from "./http.ts";
import { buildParams } from "./params.ts";
import { PACKAGE_VERSION } from "./version.ts";

export interface ServerOptions {
  apiKey?: string;
  baseUrl?: string;
  timeoutMs?: number;
  maxRetries?: number;
  fetchImpl?: typeof fetch;
  sleep?: (ms: number) => Promise<void>;
  random?: () => number;
}

function zodFor(param: CatalogueParam): z.ZodTypeAny {
  if (param.type === "boolean") {
    const schema = z.boolean().describe(param.description);
    return param.required ? schema : schema.optional();
  }
  if (param.type === "string") {
    const schema = (param.required ? z.string().min(1) : z.string()).describe(param.description);
    return param.required ? schema : schema.optional();
  }
  let schema = z.number();
  if (param.type === "integer") schema = schema.int();
  if (param.name === "latitude") schema = schema.min(-90).max(90);
  if (param.name === "longitude") schema = schema.min(-180).max(180);
  if (typeof param.min === "number") schema = schema.min(param.min);
  if (typeof param.max === "number") schema = schema.max(param.max);
  const described = schema.describe(param.description);
  return param.required ? described : described.optional();
}

function inputShape(endpoint: CatalogueEndpoint): Record<string, z.ZodTypeAny> {
  const shape: Record<string, z.ZodTypeAny> = {};
  for (const param of endpoint.params) {
    // Callers may omit the required paging pair. This server then sends 10 and 0.
    const filledWhenOmitted =
      endpoint.requiredPaging && (param.name === "batchSize" || param.name === "offset");
    shape[param.name] = zodFor(filledWhenOmitted ? { ...param, required: false } : param);
  }
  return shape;
}

function toolDescription(endpoint: CatalogueEndpoint): string {
  const parts = [
    endpoint.summary,
    `Group: ${endpoint.group}.`,
    `Client method: ${endpoint.canonicalMethod}.`,
    "Optional parameters are omitted unless you set them.",
    "The response JSON is returned unchanged.",
    `Docs: ${endpoint.docsUrl}`,
  ];
  if (endpoint.includesHazardReport) parts.push(hazardFieldSummary());
  return parts.join(" ");
}

function errorResult(error: BdcError) {
  return {
    isError: true as const,
    content: [{ type: "text" as const, text: JSON.stringify(error.toJSON()) }],
  };
}

function textResult(text: string) {
  return { content: [{ type: "text" as const, text }] };
}

async function callEndpoint(
  endpoint: CatalogueEndpoint,
  args: Record<string, unknown>,
  clientOptions: BdcClientOptions,
) {
  let client: BdcClient;
  try {
    client = new BdcClient(clientOptions);
    const params = buildParams(endpoint, args);
    const body = await client.request(endpoint.path, params);
    return textResult(body);
  } catch (err) {
    if (err instanceof BdcError) return errorResult(err);
    return errorResult(
      new BdcError({
        kind: "Network",
        path: endpoint.path,
        message: "The network request failed",
      }),
    );
  }
}

/** Build an MCP server that exposes one tool per public keyed endpoint. */
export function createServer(options: ServerOptions = {}): McpServer {
  const apiKey = options.apiKey ?? process.env.BIGDATACLOUD_API_KEY ?? "";
  const clientOptions: BdcClientOptions = {
    apiKey,
    baseUrl: options.baseUrl,
    timeoutMs: options.timeoutMs,
    maxRetries: options.maxRetries,
    fetchImpl: options.fetchImpl,
    sleep: options.sleep,
    random: options.random,
  };

  const server = new McpServer({ name: "bigdatacloud", version: PACKAGE_VERSION });
  const annotations = {
    readOnlyHint: true,
    destructiveHint: false,
    idempotentHint: true,
    openWorldHint: true,
  };

  for (const endpoint of ENDPOINTS) {
    server.registerTool(
      endpoint.id,
      {
        title: endpoint.title,
        description: toolDescription(endpoint),
        inputSchema: inputShape(endpoint),
        annotations,
      },
      async (args) => callEndpoint(endpoint, args as Record<string, unknown>, clientOptions),
    );
  }

  for (const alias of DEPRECATED_ALIASES) {
    const endpoint = ENDPOINTS.find((item) => item.id === alias.endpointId);
    if (!endpoint) {
      throw new Error(`Deprecated alias ${alias.name} does not match a public endpoint`);
    }
    const shape = inputShape(endpoint);
    if (alias.name === "bgp-prefixes") {
      shape.isIPv4 = z
        .boolean()
        .optional()
        .describe("Deprecated name for isv4. Ignored when isv4 is set.");
    }
    server.registerTool(
      alias.name,
      {
        title: `Deprecated: ${endpoint.title}`,
        description: `Deprecated: use ${endpoint.id}. ${alias.note} ${toolDescription(endpoint)}`,
        inputSchema: shape,
        annotations,
        _meta: { deprecated: true, replacedBy: endpoint.id },
      },
      async (args) =>
        callEndpoint(endpoint, mapAliasArgs(alias.name, args as Record<string, unknown>), clientOptions),
    );
  }

  return server;
}
