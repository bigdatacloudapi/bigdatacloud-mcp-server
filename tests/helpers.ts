import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import type { CatalogueEndpoint, CatalogueParam } from "../src/catalogue.ts";
import {
  EXAMPLE_ASN,
  EXAMPLE_CIDR,
  EXAMPLE_COUNTRY_CODE,
  EXAMPLE_EMAIL,
  EXAMPLE_IP,
  EXAMPLE_LATITUDE,
  EXAMPLE_LONGITUDE,
  EXAMPLE_PHONE,
  EXAMPLE_TIME_ZONE,
} from "../src/examples.ts";

export const TEST_API_KEY = "test-key-0123456789";

export interface RecordedRequest {
  url: URL;
  method: string;
  headers: Record<string, string>;
  redirect?: RequestRedirect;
}

export function recordingFetch(body: string, status = 200): {
  fetchImpl: typeof fetch;
  requests: RecordedRequest[];
} {
  const requests: RecordedRequest[] = [];
  const fetchImpl: typeof fetch = async (input, init) => {
    const url = new URL(
      typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url,
    );
    const headers: Record<string, string> = {};
    const raw = init?.headers;
    if (raw && typeof raw === "object" && !Array.isArray(raw) && !(raw instanceof Headers)) {
      for (const [key, value] of Object.entries(raw)) headers[key.toLowerCase()] = String(value);
    }
    requests.push({ url, method: init?.method ?? "GET", headers, redirect: init?.redirect });
    return new Response(body, { status, headers: { "content-type": "application/json" } });
  };
  return { fetchImpl, requests };
}

export function fixtureText(endpointId: string): string {
  const path = fileURLToPath(new URL(`./fixtures/${endpointId}.json`, import.meta.url));
  return readFileSync(path, "utf8");
}

export function sampleValue(param: CatalogueParam): unknown {
  switch (param.name) {
    case "ip":
      return EXAMPLE_IP;
    case "asn":
      return EXAMPLE_ASN;
    case "code":
      return "AU";
    case "countryCode":
      return EXAMPLE_COUNTRY_CODE;
    case "localityLanguage":
      return "en";
    case "utcReference":
      return 1_700_000_000;
    case "userAgentRaw":
      return "Mozilla/5.0";
    case "emailAddress":
      return EXAMPLE_EMAIL;
    case "number":
      return EXAMPLE_PHONE;
    case "latitude":
      return EXAMPLE_LATITUDE;
    case "longitude":
      return EXAMPLE_LONGITUDE;
    case "timeZoneId":
      return EXAMPLE_TIME_ZONE;
    case "cidr":
      return EXAMPLE_CIDR;
    case "batchSize":
      return Math.min(10, param.max ?? 10);
    case "offset":
      return 0;
    case "peersCap":
      return 5;
    case "depthLimit":
      return 1;
    case "subnetsBatchSize":
      return 5;
    case "subnetsOffset":
      return 0;
    case "sort":
      return param.enumValues?.[0] ?? "asc";
    case "order":
      return "asc";
    case "bogonsOnly":
      return false;
    case "isv4":
      return false;
    default:
      throw new Error(`no sample value for ${param.name}`);
  }
}

export function argsFor(endpoint: CatalogueEndpoint, mode: "all" | "required"): Record<string, unknown> {
  const args: Record<string, unknown> = {};
  for (const param of endpoint.params) {
    const pagingDefault = endpoint.requiredPaging && (param.name === "batchSize" || param.name === "offset");
    if (mode === "required" && !param.required) continue;
    if (mode === "required" && pagingDefault) continue;
    args[param.name] = sampleValue(param);
  }
  return args;
}

export async function withClient(server: McpServer, fn: (client: Client) => Promise<void>): Promise<void> {
  const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
  const client = new Client({ name: "bigdatacloud-test", version: "0.0.0" });
  await server.connect(serverTransport);
  await client.connect(clientTransport);
  try {
    await fn(client);
  } finally {
    await client.close();
    await server.close();
  }
}

export function toolText(result: unknown): { text: string; isError: boolean } {
  if (typeof result !== "object" || result === null) throw new Error("tool result missing");
  const record = result as { content?: unknown; isError?: boolean };
  const content = record.content;
  if (!Array.isArray(content) || content.length === 0) {
    throw new Error("tool result has no content");
  }
  const first = content[0] as { text?: unknown };
  if (typeof first.text !== "string") throw new Error("tool result is not text");
  return { text: first.text, isError: Boolean(record.isError) };
}
