import assert from "node:assert/strict";
import { test } from "node:test";
import {
  EXAMPLE_ASN,
  EXAMPLE_IP,
  EXAMPLE_LATITUDE,
  EXAMPLE_LONGITUDE,
} from "../src/examples.ts";
import { readHazardReport } from "../src/hazard.ts";
import { createServer } from "../src/server.ts";
import { toolText, withClient } from "./helpers.ts";

const apiKey = process.env.BIGDATACLOUD_API_KEY ?? "";
const live = { skip: apiKey.length === 0 };

async function call(name: string, args: Record<string, unknown>): Promise<Record<string, unknown>> {
  const server = createServer({ apiKey, maxRetries: 2 });
  let parsed: Record<string, unknown> | undefined;
  await withClient(server, async (client) => {
    const result = await client.callTool({ name, arguments: args });
    const { text, isError } = toolText(result);
    assert.equal(isError, false, text);
    parsed = JSON.parse(text) as Record<string, unknown>;
  });
  if (!parsed) throw new Error("no response");
  return parsed;
}

test("live ip-geolocation uses the header and returns a country", live, async () => {
  const body = await call("ip-geolocation", { ip: EXAMPLE_IP });
  assert.equal(body.ip, EXAMPLE_IP);
  assert.equal(typeof body.country, "object");
});

test("live hazard-report returns isAnycast as a boolean or omits it", live, async () => {
  const body = await call("hazard-report", { ip: EXAMPLE_IP });
  const view = readHazardReport(body);
  const value = view.fields.isAnycast;
  assert.ok(value === null || typeof value === "boolean");
  console.log(`hazardReport.isAnycast for ${EXAMPLE_IP}: ${String(body.isAnycast)}`);
});

test("live reverse-geocode accepts the example coordinates", live, async () => {
  const body = await call("reverse-geocode", {
    latitude: EXAMPLE_LATITUDE,
    longitude: EXAMPLE_LONGITUDE,
  });
  assert.equal(typeof body.countryName, "string");
});

test("live asn-info resolves the example ASN", live, async () => {
  const body = await call("asn-info", { asn: EXAMPLE_ASN });
  assert.equal(typeof body.asn, "string");
});

test("live country-info resolves Australia", live, async () => {
  const body = await call("country-info", { code: "AU" });
  assert.equal(body.isoAlpha2, "AU");
});
