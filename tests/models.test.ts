import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { splitConfidenceArea } from "../src/confidenceArea.ts";
import { HAZARD_FIELDS, readHazardReport } from "../src/hazard.ts";
import { fixtureText } from "./helpers.ts";

test("hazard fields stay null when absent and unknown fields stay on raw", () => {
  const view = readHazardReport({ zzUnknownFutureField: "kept-by-passthrough", isKnownAsVpn: false });
  assert.equal(view.fields.isKnownAsVpn, false);
  assert.equal(view.fields.isAnycast, null);
  assert.equal(view.fields.hostingLikelihood, null);
  assert.equal(view.fields.mailServerDomain, null);
  assert.equal(view.raw.zzUnknownFutureField, "kept-by-passthrough");
  assert.equal(Object.prototype.hasOwnProperty.call(view.fields, "zzUnknownFutureField"), false);
});

test("isAnycast is a nullable boolean on the hazard model", () => {
  const present = readHazardReport({ isAnycast: true });
  assert.equal(present.fields.isAnycast, true);
  const absent = readHazardReport({});
  assert.equal(absent.fields.isAnycast, null);
  const named = HAZARD_FIELDS.map((field) => field.name);
  assert.equal(named.includes("isAnycast"), true);
  assert.equal(named.length, 18);
  const source = readFileSync(fileURLToPath(new URL("../src/hazard.ts", import.meta.url)), "utf8");
  for (const phantom of ["isKnownAs" + "Datacenter", "isKnownAs" + "Bot", "isBlacklisted" + "AaTools"]) {
    assert.equal(source.includes(phantom), false);
  }
});

test("the hazard fixture round-trips through the raw object", () => {
  const parsed = JSON.parse(fixtureText("hazard-report")) as Record<string, unknown>;
  const view = readHazardReport(parsed);
  assert.equal(view.raw.zzUnknownFutureField, "kept-by-passthrough");
  assert.equal(view.fields.isAnycast, parsed.isAnycast);
  const full = JSON.parse(fixtureText("ip-geolocation-full")) as { hazardReport: unknown; zzUnknownFutureField: string };
  const nested = readHazardReport(full.hazardReport);
  assert.equal(nested.fields.isAnycast, false);
  assert.equal(full.zzUnknownFutureField, "kept-by-passthrough");
});

test("confidence areas split where a point repeats the ring start", () => {
  const rings = splitConfidenceArea([
    { latitude: -34.93129, longitude: 138.59669 },
    { latitude: -34.94, longitude: 138.6 },
    { latitude: -34.93, longitude: 138.61 },
    { latitude: -34.93129, longitude: 138.59669 },
    { latitude: -34.95, longitude: 138.59 },
    { latitude: -34.96, longitude: 138.58 },
    { latitude: -34.95, longitude: 138.59 },
    { latitude: -34.97, longitude: 138.57 },
  ]);
  assert.equal(rings.length, 3);
  assert.equal(rings[0]?.length, 4);
  assert.equal(rings[1]?.length, 3);
  assert.equal(rings[2]?.length, 1);
  assert.equal(rings[2]?.[0]?.latitude, -34.97);
});
