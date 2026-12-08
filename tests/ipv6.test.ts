import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { createServer } from "../src/server.ts";
import { TEST_API_KEY, recordingFetch, toolText, withClient } from "./helpers.ts";

const TOTAL_ADDRESSES = "4835703278458516698824704";
const ANNOUNCED = "39614081257132168796771975168";

function fixture(name: string): string {
  return readFileSync(fileURLToPath(new URL(`./fixtures/${name}.json`, import.meta.url)), "utf8");
}

/**
 * JSON.parse rounds integers above 2^53. Quote those tokens first so the
 * comparison is the original decimal text, then a big integer.
 */
function parseExact(text: string): unknown {
  let out = "";
  let i = 0;
  while (i < text.length) {
    const c = text[i];
    if (c === '"') {
      const start = i;
      i += 1;
      while (i < text.length) {
        if (text[i] === "\\") {
          i += 2;
          continue;
        }
        if (text[i] === '"') {
          i += 1;
          break;
        }
        i += 1;
      }
      out += text.slice(start, i);
      continue;
    }
    if (c === "-" || (c !== undefined && c >= "0" && c <= "9")) {
      const start = i;
      if (text[i] === "-") i += 1;
      const digitsStart = i;
      while (i < text.length && text[i]! >= "0" && text[i]! <= "9") i += 1;
      const digits = i - digitsStart;
      if (text[i] === "." || text[i] === "e" || text[i] === "E") {
        if (text[i] === ".") {
          i += 1;
          while (i < text.length && text[i]! >= "0" && text[i]! <= "9") i += 1;
        }
        if (text[i] === "e" || text[i] === "E") {
          i += 1;
          if (text[i] === "+" || text[i] === "-") i += 1;
          while (i < text.length && text[i]! >= "0" && text[i]! <= "9") i += 1;
        }
        out += text.slice(start, i);
        continue;
      }
      const token = text.slice(start, i);
      out += digits > 15 ? `"${token}"` : token;
      continue;
    }
    out += c ?? "";
    i += 1;
  }
  return JSON.parse(out);
}

function exactInteger(value: unknown, expected: string): void {
  assert.equal(typeof value, "string");
  assert.equal(value, expected);
  assert.equal(BigInt(value as string), BigInt(expected));
  assert.notEqual(value, "0");
}

test("IPv6 confidence totalAddresses keeps the full 128-bit count", () => {
  const text = fixture("ipv6-with-confidence");
  const parsed = parseExact(text) as { network: { totalAddresses: unknown } };
  exactInteger(parsed.network.totalAddresses, TOTAL_ADDRESSES);
  assert.match(text, new RegExp(`"totalAddresses": ${TOTAL_ADDRESSES}(?!\\d)`));
});

test("IPv6 network-by-cidr keeps announced size and address counts", () => {
  const text = fixture("ipv6-network-by-cidr");
  const parsed = parseExact(text) as {
    networks: Array<{ totalAnnounced?: unknown; size?: unknown; totalAddresses?: unknown }>;
  };
  const first = parsed.networks[0];
  const second = parsed.networks[1];
  assert.ok(first && second);
  exactInteger(first.totalAnnounced, ANNOUNCED);
  exactInteger(first.size, ANNOUNCED);
  exactInteger(second.totalAddresses, ANNOUNCED);
  assert.match(text, new RegExp(`"totalAnnounced": ${ANNOUNCED}(?!\\d)`));
  assert.match(text, new RegExp(`"size": ${ANNOUNCED}(?!\\d)`));
  assert.match(text, new RegExp(`"totalAddresses": ${ANNOUNCED}(?!\\d)`));
});

test("tool results keep the raw IPv6 address-count text", async () => {
  const confidence = fixture("ipv6-with-confidence");
  const confidenceFetch = recordingFetch(confidence, 200);
  const confidenceServer = createServer({
    apiKey: TEST_API_KEY,
    fetchImpl: confidenceFetch.fetchImpl,
    maxRetries: 0,
  });
  await withClient(confidenceServer, async (client) => {
    const result = await client.callTool({
      name: "ip-geolocation-with-confidence",
      arguments: { ip: "2001:db8:4860::8888" },
    });
    const { text, isError } = toolText(result);
    assert.equal(isError, false);
    assert.equal(text, confidence);
    assert.match(text, new RegExp(`"totalAddresses": ${TOTAL_ADDRESSES}(?!\\d)`));
    const parsed = parseExact(text) as { network: { totalAddresses: unknown } };
    exactInteger(parsed.network.totalAddresses, TOTAL_ADDRESSES);
  });

  const networks = fixture("ipv6-network-by-cidr");
  const networkFetch = recordingFetch(networks, 200);
  const networkServer = createServer({
    apiKey: TEST_API_KEY,
    fetchImpl: networkFetch.fetchImpl,
    maxRetries: 0,
  });
  await withClient(networkServer, async (client) => {
    const result = await client.callTool({
      name: "network-by-cidr",
      arguments: { cidr: "2001:db8::/32" },
    });
    const { text, isError } = toolText(result);
    assert.equal(isError, false);
    assert.equal(text, networks);
    const parsed = parseExact(text) as {
      networks: Array<{ totalAnnounced?: unknown; size?: unknown; totalAddresses?: unknown }>;
    };
    const first = parsed.networks[0];
    const second = parsed.networks[1];
    assert.ok(first && second);
    exactInteger(first.totalAnnounced, ANNOUNCED);
    exactInteger(first.size, ANNOUNCED);
    exactInteger(second.totalAddresses, ANNOUNCED);
  });
});
