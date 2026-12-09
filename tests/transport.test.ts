import assert from "node:assert/strict";
import { createServer as createHttpServer, type IncomingMessage, type ServerResponse } from "node:http";
import type { AddressInfo } from "node:net";
import { test } from "node:test";
import { inspect } from "node:util";
import { ENDPOINTS } from "../src/catalogue.generated.ts";
import { BdcError, redactSecret } from "../src/errors.ts";
import { BdcClient, DEFAULT_MAX_RETRIES } from "../src/http.ts";
import { buildParams } from "../src/params.ts";
import { createServer } from "../src/server.ts";
import { TEST_API_KEY, toolText, withClient } from "./helpers.ts";

function listen(host: string, onRequest: (req: IncomingMessage, res: ServerResponse) => void) {
  const server = createHttpServer(onRequest);
  return new Promise<{ server: ReturnType<typeof createHttpServer>; port: number }>((resolve) => {
    server.listen(0, host, () => {
      const address = server.address() as AddressInfo;
      resolve({ server, port: address.port });
    });
  });
}

async function close(server: ReturnType<typeof createHttpServer>): Promise<void> {
  await new Promise<void>((resolve, reject) => {
    server.close((err) => (err ? reject(err) : resolve()));
  });
}

test("the key is removed entirely, including from inspect output", () => {
  assert.equal(redactSecret(`prefix ${TEST_API_KEY} suffix`, TEST_API_KEY), "prefix [redacted] suffix");
  assert.equal(redactSecret("no secret", TEST_API_KEY), "no secret");
  const client = new BdcClient({ apiKey: TEST_API_KEY, maxRetries: 0 });
  assert.equal(inspect(client).includes(TEST_API_KEY), false);
  assert.equal(JSON.stringify(client).includes(TEST_API_KEY), false);
});

test("a key with a disallowed character fails before any request", () => {
  const bad = `abc${String.fromCharCode(1)}def`;
  assert.throws(
    () =>
      new BdcClient({
        apiKey: bad,
        fetchImpl: async () => {
          throw new Error("fetch should not run");
        },
      }),
    (err: unknown) => {
      assert.ok(err instanceof BdcError);
      assert.equal(err.kind, "Configuration");
      assert.equal(err.message.includes(bad), false);
      assert.equal(err.message.includes(String.fromCharCode(1)), false);
      return true;
    },
  );
});

test("the base URL must be https, or http on a loopback host", () => {
  for (const baseUrl of ["ftp://example.com", "http://example.com", "api-bdc.net"]) {
    assert.throws(() => new BdcClient({ apiKey: TEST_API_KEY, baseUrl }), (err: unknown) => {
      assert.ok(err instanceof BdcError);
      assert.equal(err.kind, "Configuration");
      return true;
    });
  }
  for (const baseUrl of ["http://127.0.0.1:9", "http://localhost:9", "http://[::1]:9", "https://api-bdc.net"]) {
    const client = new BdcClient({ apiKey: TEST_API_KEY, baseUrl, maxRetries: 0 });
    assert.equal(inspect(client).includes(TEST_API_KEY), false);
  }
});

test("501 and 520 are retried three times by default, and 429 is sent once", async () => {
  assert.equal(DEFAULT_MAX_RETRIES, 2);
  for (const status of [501, 520]) {
    let calls = 0;
    const client = new BdcClient({
      apiKey: TEST_API_KEY,
      sleep: async () => {},
      fetchImpl: async () => {
        calls += 1;
        return new Response("unavailable", { status });
      },
    });
    await assert.rejects(client.request("/data/ip-geolocation"), (err: unknown) => {
      assert.ok(err instanceof BdcError);
      assert.equal(err.kind, "Server");
      assert.equal(err.status, status);
      return true;
    });
    assert.equal(calls, 3, String(status));
  }

  let limited = 0;
  const once = new BdcClient({
    apiKey: TEST_API_KEY,
    sleep: async () => {
      throw new Error("should not sleep");
    },
    fetchImpl: async () => {
      limited += 1;
      return new Response(JSON.stringify({ description: "Too many requests" }), { status: 429 });
    },
  });
  await assert.rejects(once.request("/data/user-risk"), (err: unknown) => {
    assert.ok(err instanceof BdcError);
    assert.equal(err.kind, "InvalidRequest");
    return true;
  });
  assert.equal(limited, 1);
});

test("a non-object 2xx body is a Server error and is not retried", async () => {
  const cases = [
    { body: "<html>proxy</html>", message: "The response was not JSON" },
    { body: "", message: "The response was not JSON" },
    { body: "null", message: "The response was not a JSON object" },
    { body: "[1,2]", message: "The response was not a JSON object" },
    { body: '"x"', message: "The response was not a JSON object" },
    { body: "42", message: "The response was not a JSON object" },
    { body: "true", message: "The response was not a JSON object" },
  ];
  for (const item of cases) {
    let calls = 0;
    const client = new BdcClient({
      apiKey: TEST_API_KEY,
      sleep: async () => {
        throw new Error("should not sleep");
      },
      fetchImpl: async () => {
        calls += 1;
        return new Response(item.body, { status: 200, headers: { "content-type": "text/html" } });
      },
    });
    await assert.rejects(client.request("/data/ip-geolocation"), (err: unknown) => {
      assert.ok(err instanceof BdcError);
      assert.equal(err.kind, "Server");
      assert.equal(err.message, item.message);
      return true;
    });
    assert.equal(calls, 1, JSON.stringify(item.body));
  }
});

test("a 500 is a Server error and the key is not in the text", async () => {
  const client = new BdcClient({
    apiKey: TEST_API_KEY,
    maxRetries: 0,
    fetchImpl: async () =>
      new Response(`unavailable ${TEST_API_KEY}`, { status: 500, headers: { "content-type": "text/plain" } }),
  });
  await assert.rejects(client.request("/data/ip-geolocation"), (err: unknown) => {
    assert.ok(err instanceof BdcError);
    assert.equal(err.kind, "Server");
    const text = JSON.stringify(err);
    assert.equal(text.includes(TEST_API_KEY), false);
    assert.match(text, /\[redacted\]/);
    return true;
  });
});

test("a JSON object 2xx body is returned as the original text", async () => {
  const raw = '{"totalAddresses": 4835703278458516698824704}';
  const client = new BdcClient({
    apiKey: TEST_API_KEY,
    maxRetries: 0,
    fetchImpl: async () => new Response(raw, { status: 200 }),
  });
  assert.equal(await client.request("/data/ip-geolocation-with-confidence"), raw);
});

test("a redirect is refused after one attempt and the key is not forwarded", async () => {
  const received: { count: number; key: string | undefined } = { count: 0, key: undefined };
  const landing = await listen("localhost", (req, res) => {
    received.count += 1;
    received.key = req.headers["x-bdc-key"] as string | undefined;
    res.writeHead(200, { "content-type": "application/json" });
    res.end("{}");
  });
  let attempts = 0;
  const origin = await listen("127.0.0.1", (_req, res) => {
    attempts += 1;
    res.writeHead(302, { Location: `http://localhost:${landing.port}/landed` });
    res.end();
  });
  try {
    const client = new BdcClient({
      apiKey: TEST_API_KEY,
      baseUrl: `http://127.0.0.1:${origin.port}`,
      timeoutMs: 2000,
    });
    await assert.rejects(client.request("/data/ip-geolocation"), (err: unknown) => {
      assert.ok(err instanceof BdcError);
      assert.equal(err.kind, "Server");
      assert.equal(err.message, "unexpected redirect");
      assert.equal(err.message.includes(TEST_API_KEY), false);
      return true;
    });
    assert.equal(attempts, 1);
    assert.equal(received.count, 0);
    assert.equal(received.key, undefined);
  } finally {
    await close(origin.server);
    await close(landing.server);
  }
});

test("a stalled body ends with the attempt timeout", async () => {
  const origin = await listen("127.0.0.1", (_req, res) => {
    res.writeHead(200, { "content-type": "application/json" });
    res.write('{"ok":');
  });
  try {
    const client = new BdcClient({
      apiKey: TEST_API_KEY,
      baseUrl: `http://127.0.0.1:${origin.port}`,
      timeoutMs: 200,
      maxRetries: 0,
    });
    const started = Date.now();
    await assert.rejects(client.request("/data/country-info", { code: "AU" }), (err: unknown) => {
      assert.ok(err instanceof BdcError);
      assert.equal(err.kind, "Network");
      return true;
    });
    assert.ok(Date.now() - started < 5000);
  } finally {
    origin.server.closeAllConnections?.();
    await close(origin.server);
  }
});

test("cancelling the caller stops the retries", async () => {
  let calls = 0;
  const origin = await listen("127.0.0.1", (_req, res) => {
    calls += 1;
    res.writeHead(200, { "content-type": "application/json" });
    res.write('{"ok":');
  });
  const controller = new AbortController();
  try {
    const client = new BdcClient({
      apiKey: TEST_API_KEY,
      baseUrl: `http://127.0.0.1:${origin.port}`,
      timeoutMs: 30_000,
    });
    const pending = client.request("/data/ip-geolocation", {}, controller.signal);
    controller.abort();
    await assert.rejects(pending, (err: unknown) => {
      assert.ok(err instanceof BdcError);
      assert.equal(err.message, "The request was cancelled");
      return true;
    });
    assert.ok(calls <= 1);
  } finally {
    origin.server.closeAllConnections?.();
    await close(origin.server);
  }
});

test("depthLimit 0 and out-of-range paging are Configuration and do not call the API", async () => {
  const network = ENDPOINTS.find((item) => item.id === "network-by-cidr");
  const rank = ENDPOINTS.find((item) => item.id === "asn-rank-list");
  assert.ok(network && rank);
  assert.throws(() => buildParams(network, { cidr: "2001:db8::/32", depthLimit: 0 }), (err: unknown) => {
    assert.ok(err instanceof BdcError);
    assert.equal(err.kind, "Configuration");
    return true;
  });
  assert.throws(() => buildParams(rank, { batchSize: -5, offset: -1 }), (err: unknown) => {
    assert.ok(err instanceof BdcError);
    assert.equal(err.kind, "Configuration");
    return true;
  });
  assert.throws(() => buildParams(rank, { batchSize: 0 }), (err: unknown) => {
    assert.ok(err instanceof BdcError);
    assert.equal(err.kind, "Configuration");
    return true;
  });

  let calls = 0;
  const server = createServer({
    apiKey: TEST_API_KEY,
    maxRetries: 0,
    fetchImpl: async () => {
      calls += 1;
      return new Response("{}", { status: 200 });
    },
  });
  await withClient(server, async (client) => {
    const result = await client.callTool({
      name: "network-by-cidr",
      arguments: { cidr: "2001:db8::/32", depthLimit: 0 },
    });
    const { text, isError } = toolText(result);
    assert.equal(isError, true);
    assert.equal((JSON.parse(text) as { kind: string }).kind, "Configuration");
    assert.equal(calls, 0);
  });
});

test("string arguments are trimmed before they are sent", async () => {
  let sent = "";
  const client = new BdcClient({
    apiKey: TEST_API_KEY,
    maxRetries: 0,
    fetchImpl: async (input) => {
      sent = input instanceof URL ? input.search : String(input);
      return new Response("{}", { status: 200 });
    },
  });
  const endpoint = ENDPOINTS.find((item) => item.id === "ip-geolocation");
  assert.ok(endpoint);
  const params = buildParams(endpoint, { ip: "  2001:db8::1  " });
  await client.request(endpoint.path, params);
  assert.match(sent, /ip=2001%3Adb8%3A%3A1(?:&|$)/);
  assert.equal(sent.includes("+"), false);
  assert.equal(sent.includes("%20"), false);
});

test("a string where a number is required is an untyped schema error, and enums are advertised", async () => {
  let calls = 0;
  const server = createServer({
    apiKey: TEST_API_KEY,
    maxRetries: 0,
    fetchImpl: async () => {
      calls += 1;
      return new Response("{}", { status: 200 });
    },
  });
  await withClient(server, async (client) => {
    const listed = await client.listTools();
    assert.equal(listed.tools.length, 26);
    const rank = listed.tools.find((tool) => tool.name === "asn-rank-list");
    const properties = (
      rank?.inputSchema as { properties?: Record<string, { enum?: string[] }> }
    ).properties;
    assert.deepEqual(properties?.order?.enum, ["asc", "desc"]);
    assert.ok(properties?.sort?.enum?.includes("rank"));
    const result = await client.callTool({
      name: "asn-rank-list",
      arguments: { batchSize: "10" },
    });
    const { text, isError } = toolText(result);
    assert.equal(isError, true);
    assert.match(text, /-32602/);
    assert.equal(calls, 0);
  });
});
