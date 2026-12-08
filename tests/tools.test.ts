import assert from "node:assert/strict";
import { test } from "node:test";
import { ENDPOINTS } from "../src/catalogue.generated.ts";
import { EXAMPLE_IP } from "../src/examples.ts";
import { PACKAGE_VERSION } from "../src/version.ts";
import { createServer } from "../src/server.ts";
import {
  TEST_API_KEY,
  argsFor,
  fixtureText,
  recordingFetch,
  toolText,
  withClient,
} from "./helpers.ts";

test("lists the 26 public tools", async () => {
  const recorded = recordingFetch("{}", 200);
  const server = createServer({ apiKey: TEST_API_KEY, fetchImpl: recorded.fetchImpl, maxRetries: 0 });
  await withClient(server, async (client) => {
    const listed = await client.listTools();
    const names = listed.tools.map((tool) => tool.name).sort();
    const expected = ENDPOINTS.map((endpoint) => endpoint.id).sort();
    assert.deepEqual(names, expected);
    assert.equal(names.length, 26);
    assert.equal(names.includes("all-countries"), false);
    assert.equal(names.includes("ip-hazard-report"), false);
    assert.equal(recorded.requests.length, 0);
  });
});

for (const endpoint of ENDPOINTS) {
  test(`${endpoint.id} sends x-bdc-key, the wire params, and the raw fixture`, async () => {
    const fixture = fixtureText(endpoint.id);
    const recorded = recordingFetch(fixture, 200);
    const server = createServer({
      apiKey: TEST_API_KEY,
      fetchImpl: recorded.fetchImpl,
      maxRetries: 0,
      sleep: async () => {},
    });
    await withClient(server, async (client) => {
      const result = await client.callTool({ name: endpoint.id, arguments: argsFor(endpoint, "all") });
      const { text, isError } = toolText(result);
      assert.equal(isError, false);
      assert.equal(text, fixture);
      assert.match(text, /zzUnknownFutureField/);

      assert.equal(recorded.requests.length, 1);
      const request = recorded.requests[0];
      assert.ok(request);
      assert.equal(request.method, "GET");
      assert.equal(request.redirect, "manual");
      assert.equal(request.url.pathname, endpoint.path);
      assert.equal(request.headers["x-bdc-key"], TEST_API_KEY);
      assert.equal(request.headers.accept, "application/json");
      assert.equal(request.headers["user-agent"], `bigdatacloud-mcp/${PACKAGE_VERSION} (node/${process.version})`);
      assert.equal(request.url.searchParams.has("key"), false);
      assert.equal(request.url.href.includes("key="), false);
      for (const param of endpoint.params) {
        assert.equal(request.url.searchParams.get(param.name), String(argsFor(endpoint, "all")[param.name]));
      }
    });
  });

  test(`${endpoint.id} omits optional params that the caller did not set`, async () => {
    const recorded = recordingFetch(fixtureText(endpoint.id), 200);
    const server = createServer({
      apiKey: TEST_API_KEY,
      fetchImpl: recorded.fetchImpl,
      maxRetries: 0,
    });
    await withClient(server, async (client) => {
      const result = await client.callTool({ name: endpoint.id, arguments: argsFor(endpoint, "required") });
      assert.equal(toolText(result).isError, false);
      const request = recorded.requests[0];
      assert.ok(request);
      for (const param of endpoint.params) {
        const paging = endpoint.requiredPaging && (param.name === "batchSize" || param.name === "offset");
        if (!param.required && !paging) {
          assert.equal(request.url.searchParams.has(param.name), false, param.name);
        }
      }
      if (endpoint.requiredPaging) {
        assert.equal(request.url.searchParams.get("batchSize"), "10");
        assert.equal(request.url.searchParams.get("offset"), "0");
      }
    });
  });
}

test("ip is optional on ip geolocation", async () => {
  const recorded = recordingFetch(fixtureText("ip-geolocation"), 200);
  const server = createServer({ apiKey: TEST_API_KEY, fetchImpl: recorded.fetchImpl, maxRetries: 0 });
  await withClient(server, async (client) => {
    const result = await client.callTool({ name: "ip-geolocation", arguments: {} });
    assert.equal(toolText(result).isError, false);
    const request = recorded.requests[0];
    assert.ok(request);
    assert.equal(request.url.searchParams.has("ip"), false);
    assert.equal(request.url.search, "");
  });
});

test("address-space-stats-ipv4 has no query string", async () => {
  const recorded = recordingFetch(fixtureText("address-space-stats-ipv4"), 200);
  const server = createServer({ apiKey: TEST_API_KEY, fetchImpl: recorded.fetchImpl, maxRetries: 0 });
  await withClient(server, async (client) => {
    const result = await client.callTool({ name: "address-space-stats-ipv4", arguments: {} });
    assert.equal(toolText(result).text.includes("zzUnknownFutureField"), true);
    const request = recorded.requests[0];
    assert.ok(request);
    assert.equal(request.url.pathname, "/data/address-space-stats-ipv4");
    assert.equal(request.url.search, "");
  });
});

test("a null hazard field is not rewritten", async () => {
  const body = JSON.stringify({ isAnycast: null, isKnownAsVpn: null, zzUnknownFutureField: "kept-by-passthrough" });
  const recorded = recordingFetch(body, 200);
  const server = createServer({ apiKey: TEST_API_KEY, fetchImpl: recorded.fetchImpl, maxRetries: 0 });
  await withClient(server, async (client) => {
    const result = await client.callTool({ name: "hazard-report", arguments: { ip: EXAMPLE_IP } });
    assert.equal(toolText(result).text, body);
  });
});
