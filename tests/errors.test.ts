import assert from "node:assert/strict";
import { test } from "node:test";
import { ENDPOINTS } from "../src/catalogue.generated.ts";
import { BdcError, classifyStatus } from "../src/errors.ts";
import { BdcClient } from "../src/http.ts";
import { buildParams } from "../src/params.ts";
import { createServer } from "../src/server.ts";
import { TEST_API_KEY, toolText, withClient } from "./helpers.ts";

const endpoint = ENDPOINTS.find((item) => item.id === "ip-geolocation");
if (!endpoint) throw new Error("ip-geolocation missing");

test("403 descriptions map to quota, invalid key, or access denied", () => {
  assert.equal(
    classifyStatus(403, "the maximum allowed amount of monthly api requests has been reached"),
    "QuotaExceeded",
  );
  assert.equal(classifyStatus(403, "Monthly allowance reached for this key"), "QuotaExceeded");
  assert.equal(
    classifyStatus(403, "Access denied or your quota limit has been exceeded"),
    "InvalidKey",
  );
  assert.equal(
    classifyStatus(403, "Access denied, or your quota limit has been exceeded."),
    "InvalidKey",
  );
  assert.equal(classifyStatus(403, "Monthly quota exceeded"), "AccessDenied");
  assert.equal(classifyStatus(403, "Plan limit reached"), "AccessDenied");
  assert.equal(classifyStatus(403, "You have exceeded the monthly allowance"), "AccessDenied");
  assert.equal(classifyStatus(403, "quota"), "AccessDenied");
  assert.equal(classifyStatus(403, "Invalid API key"), "AccessDenied");
  assert.equal(classifyStatus(403, "Unauthorized"), "AccessDenied");
  assert.equal(classifyStatus(403, "Access denied"), "AccessDenied");
  assert.equal(classifyStatus(403, "Forbidden"), "AccessDenied");
  assert.equal(classifyStatus(401, ""), "InvalidRequest");
  assert.equal(classifyStatus(401, "Invalid API key"), "InvalidRequest");
  assert.equal(classifyStatus(429, "Too many requests"), "InvalidRequest");
  assert.equal(classifyStatus(302, "Found"), "Server");
  assert.equal(classifyStatus(501, "Not implemented"), "Server");
  assert.equal(classifyStatus(520, "Unknown"), "Server");
  assert.equal(classifyStatus(404, "missing"), "NotFound");
  assert.equal(classifyStatus(400, "bad"), "InvalidRequest");
  assert.equal(classifyStatus(405, "The requested IP address is not valid"), "InvalidRequest");
  assert.equal(classifyStatus(500, "retry"), "Server");
  assert.equal(classifyStatus(402, "payment required"), "InvalidRequest");
});

test("client validation rejects empty required values and out-of-range numbers", () => {
  const country = ENDPOINTS.find((item) => item.id === "country-info");
  const reverse = ENDPOINTS.find((item) => item.id === "reverse-geocode");
  const prefixes = ENDPOINTS.find((item) => item.id === "prefixes-list");
  const peers = ENDPOINTS.find((item) => item.id === "asn-info-full");
  assert.ok(country && reverse && prefixes && peers);

  assert.throws(() => buildParams(country, { code: "  " }), (err: unknown) => {
    assert.ok(err instanceof BdcError);
    assert.equal(err.kind, "Configuration");
    return true;
  });
  assert.throws(() => buildParams(reverse, { latitude: 91, longitude: 0 }), (err: unknown) => {
    assert.ok(err instanceof BdcError);
    assert.equal(err.kind, "Configuration");
    return true;
  });
  assert.throws(() => buildParams(reverse, { latitude: 0, longitude: 181 }), (err: unknown) => {
    assert.ok(err instanceof BdcError);
    assert.equal(err.kind, "Configuration");
    return true;
  });
  assert.throws(() => buildParams(prefixes, { batchSize: 1001 }), (err: unknown) => {
    assert.ok(err instanceof BdcError);
    assert.equal(err.kind, "Configuration");
    return true;
  });
  assert.throws(() => buildParams(peers, { asn: "AS14618", peersCap: 51 }), (err: unknown) => {
    assert.ok(err instanceof BdcError);
    assert.equal(err.kind, "Configuration");
    return true;
  });
  const edges = buildParams(reverse, { latitude: -90, longitude: 180 });
  assert.equal(edges.latitude, -90);
  assert.equal(edges.longitude, 180);
});

test("a missing key fails before any request", async () => {
  let called = false;
  const server = createServer({
    apiKey: "  ",
    maxRetries: 0,
    fetchImpl: async () => {
      called = true;
      return new Response("{}", { status: 200 });
    },
  });
  await withClient(server, async (client) => {
    const result = await client.callTool({ name: "user-risk", arguments: {} });
    const { text, isError } = toolText(result);
    assert.equal(isError, true);
    const body = JSON.parse(text) as { kind: string; message: string };
    assert.equal(body.kind, "Configuration");
    assert.match(body.message, /BIGDATACLOUD_API_KEY/);
    assert.equal(called, false);
  });
});

test("HTTP errors keep the status, path and description, and hide the key", async () => {
  const cases: { status: number; description: string; kind: string }[] = [
    { status: 403, description: "Access denied or your quota limit has been exceeded", kind: "InvalidKey" },
    {
      status: 403,
      description: "the maximum allowed amount of monthly api requests has been reached",
      kind: "QuotaExceeded",
    },
    { status: 403, description: "monthly quota exceeded", kind: "AccessDenied" },
    { status: 403, description: "Forbidden", kind: "AccessDenied" },
    { status: 401, description: "Unauthorized", kind: "InvalidRequest" },
    { status: 404, description: "Found no valid entry for the request", kind: "NotFound" },
    { status: 405, description: "The requested IP address is not valid", kind: "InvalidRequest" },
    { status: 400, description: "Bad request", kind: "InvalidRequest" },
  ];
  for (const item of cases) {
    let calls = 0;
    const server = createServer({
      apiKey: TEST_API_KEY,
      maxRetries: 2,
      sleep: async () => {},
      fetchImpl: async () => {
        calls += 1;
        return new Response(
          JSON.stringify({ status: item.status, description: `${item.description} ${TEST_API_KEY}` }),
          { status: item.status },
        );
      },
    });
    await withClient(server, async (client) => {
      const result = await client.callTool({ name: "ip-geolocation", arguments: { ip: "54.91.86.70" } });
      const { text, isError } = toolText(result);
      assert.equal(isError, true);
      const body = JSON.parse(text) as { kind: string; status: number; path: string; description: string; message: string; body: string };
      assert.equal(body.kind, item.kind);
      assert.equal(body.status, item.status);
      assert.equal(body.path, "/data/ip-geolocation");
      assert.equal(body.description.includes(TEST_API_KEY), false);
      assert.equal(body.message.includes(TEST_API_KEY), false);
      assert.equal(body.body.includes(TEST_API_KEY), false);
      assert.match(body.description, /\[redacted\]/);
      assert.equal(body.description.includes(TEST_API_KEY.slice(0, 4) + "…"), false);
      assert.equal(text.includes("402"), false);
      assert.equal(calls, 1);
    });
  }
});

test("retries network failures and 500s, and does not retry 403", async () => {
  const sleeps: number[] = [];
  let calls = 0;
  const client = new BdcClient({
    apiKey: TEST_API_KEY,
    maxRetries: 2,
    random: () => 0,
    sleep: async (ms) => {
      sleeps.push(ms);
    },
    fetchImpl: async () => {
      calls += 1;
      if (calls < 3) return new Response("unavailable", { status: 500 });
      return new Response("{\"ok\":true}", { status: 200 });
    },
  });
  const body = await client.request("/data/ip-geolocation", { ip: "54.91.86.70" });
  assert.equal(body, "{\"ok\":true}");
  assert.equal(calls, 3);
  assert.deepEqual(sleeps, [100, 200]);

  let denied = 0;
  const noRetry = new BdcClient({
    apiKey: TEST_API_KEY,
    maxRetries: 2,
    sleep: async () => {
      throw new Error("should not sleep");
    },
    fetchImpl: async () => {
      denied += 1;
      return new Response(
        JSON.stringify({ description: "Access denied or your quota limit has been exceeded" }),
        { status: 403 },
      );
    },
  });
  await assert.rejects(noRetry.request("/data/hazard-report", {}), (err: unknown) => {
    assert.ok(err instanceof BdcError);
    assert.equal(err.kind, "InvalidKey");
    return true;
  });
  assert.equal(denied, 1);

  let quotaWord = 0;
  const quotaAlone = new BdcClient({
    apiKey: TEST_API_KEY,
    maxRetries: 2,
    sleep: async () => {
      throw new Error("should not sleep");
    },
    fetchImpl: async () => {
      quotaWord += 1;
      return new Response(JSON.stringify({ description: "quota" }), { status: 403 });
    },
  });
  await assert.rejects(quotaAlone.request("/data/user-risk", {}), (err: unknown) => {
    assert.ok(err instanceof BdcError);
    assert.equal(err.kind, "AccessDenied");
    return true;
  });
  assert.equal(quotaWord, 1);
});

test("a network failure becomes Network after the retries", async () => {
  let calls = 0;
  const client = new BdcClient({
    apiKey: TEST_API_KEY,
    maxRetries: 2,
    sleep: async () => {},
    fetchImpl: async () => {
      calls += 1;
      throw new Error(`socket hang up ${TEST_API_KEY}`);
    },
  });
  await assert.rejects(client.request("/data/country-info", { code: "AU" }), (err: unknown) => {
    assert.ok(err instanceof BdcError);
    assert.equal(err.kind, "Network");
    assert.equal(err.message.includes(TEST_API_KEY), false);
    assert.equal(err.path, "/data/country-info");
    return true;
  });
  assert.equal(calls, 3);
});

test("request refuses a path that is not a public endpoint", async () => {
  const client = new BdcClient({
    apiKey: TEST_API_KEY,
    maxRetries: 0,
    fetchImpl: async () => {
      throw new Error("fetch should not run");
    },
  });
  const unpublished = ["/data", ["not", "a", "real", "endpoint"].join("-")].join("/");
  await assert.rejects(client.request(unpublished), (err: unknown) => {
    assert.ok(err instanceof BdcError);
    assert.equal(err.kind, "Configuration");
    return true;
  });
});

test("an out-of-range latitude does not call the API", async () => {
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
      name: "reverse-geocode",
      arguments: { latitude: 90.1, longitude: 0 },
    });
    const { text, isError } = toolText(result);
    assert.equal(isError, true);
    const body = JSON.parse(text) as { kind: string };
    assert.equal(body.kind, "Configuration");
    assert.equal(calls, 0);
  });
});
