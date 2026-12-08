import assert from "node:assert/strict";
import { test } from "node:test";
import { DEPRECATED_ALIASES } from "../src/aliases.ts";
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

test("lists the 26 public tools and the deprecated aliases", async () => {
  const recorded = recordingFetch("{}", 200);
  const server = createServer({ apiKey: TEST_API_KEY, fetchImpl: recorded.fetchImpl, maxRetries: 0 });
  await withClient(server, async (client) => {
    const listed = await client.listTools();
    const names = listed.tools.map((tool) => tool.name);
    for (const endpoint of ENDPOINTS) {
      assert.ok(names.includes(endpoint.id), endpoint.id);
    }
    for (const alias of DEPRECATED_ALIASES) {
      const tool = listed.tools.find((item) => item.name === alias.name);
      assert.ok(tool, alias.name);
      assert.match(tool.description ?? "", /^Deprecated: use /);
      assert.equal(tool._meta?.deprecated, true);
      assert.equal(tool._meta?.replacedBy, alias.endpointId);
    }
    assert.equal(names.includes("all-countries"), false);
    assert.equal(names.filter((name) => ENDPOINTS.some((endpoint) => endpoint.id === name)).length, 26);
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

test("deprecated aliases call the canonical path", async () => {
  for (const alias of DEPRECATED_ALIASES) {
    const endpoint = ENDPOINTS.find((item) => item.id === alias.endpointId);
    assert.ok(endpoint);
    const recorded = recordingFetch(fixtureText(endpoint.id), 200);
    const server = createServer({ apiKey: TEST_API_KEY, fetchImpl: recorded.fetchImpl, maxRetries: 0 });
    const args = argsFor(endpoint, "required");
    if (alias.name === "bgp-prefixes") args.isIPv4 = false;
    await withClient(server, async (client) => {
      const result = await client.callTool({ name: alias.name, arguments: args });
      assert.equal(toolText(result).isError, false);
      const request = recorded.requests[0];
      assert.ok(request);
      assert.equal(request.url.pathname, endpoint.path);
      assert.equal(request.headers["x-bdc-key"], TEST_API_KEY);
      assert.equal(request.url.searchParams.has("key"), false);
      if (alias.name === "bgp-prefixes") {
        assert.equal(request.url.searchParams.get("isv4"), "false");
        assert.equal(request.url.searchParams.has("isIPv4"), false);
      }
    });
  }
});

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
