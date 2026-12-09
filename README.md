# BigDataCloud MCP Server

MCP server for the BigDataCloud public keyed API: IP geolocation, reverse geocoding, network engineering, and phone and email verification. Twenty-six tools, one per public endpoint.

[![npm](https://img.shields.io/npm/v/@bigdatacloudapi/mcp-server)](https://www.npmjs.com/package/@bigdatacloudapi/mcp-server)
[![CI](https://github.com/bigdatacloudapi/bigdatacloud-mcp-server/actions/workflows/ci.yml/badge.svg)](https://github.com/bigdatacloudapi/bigdatacloud-mcp-server/actions/workflows/ci.yml)
[![Licence: MIT](https://img.shields.io/badge/licence-MIT-blue.svg)](./LICENSE)
[![bigdatacloudapi/bigdatacloud-mcp-server MCP server](https://glama.ai/mcp/servers/bigdatacloudapi/bigdatacloud-mcp-server/badges/score.svg)](https://glama.ai/mcp/servers/bigdatacloudapi/bigdatacloud-mcp-server)

## Get an API key

Create a key at [bigdatacloud.com/signup](https://www.bigdatacloud.com/signup) (the "Get Free Key" link on the [SDK page](https://www.bigdatacloud.com/docs/sdks)). The free tier can call every public endpoint, with a monthly volume limit. More volume is on the [API packages](https://www.bigdatacloud.com/pricing) page.

## Install

```bash
npx -y @bigdatacloudapi/mcp-server
```

Requires Node.js 22 or newer (22, 24 and 26 are the supported release lines).

## Quick-start

```json
{
  "mcpServers": { "bigdatacloud": {
    "command": "npx",
    "args": ["-y", "@bigdatacloudapi/mcp-server"]
  } }
}
```

The server reads the key from the `BIGDATACLOUD_API_KEY` environment variable. Export it in the shell that starts the client, or add an `env` block only on a machine you control. Do not commit the key.

The same command works in Claude Desktop and Cursor (`.cursor/mcp.json`, under `mcpServers`). In VS Code, use `.vscode/mcp.json` with a top-level `servers` key (`mcp.servers` belongs in `settings.json`). After it is connected, ask for the city of `54.91.86.70`.

## Authentication

Every request sends the key in the `x-bdc-key` header. The key is never placed in the query string, a log line or an error message. A missing key, or a key that contains a character outside printable ASCII, fails before any request, with kind `Configuration`.

The keyed API is for server-side use. Browser and mobile apps should use a keyless client-side package instead, for example [`bigdatacloud-reverse-geocode-client`](https://www.npmjs.com/package/bigdatacloud-reverse-geocode-client). The full list is on the [SDK page](https://www.bigdatacloud.com/docs/sdks).

## All endpoints

Each tool name is the last segment of the path (`ip-geolocation`, `hazard-report`, and so on). The Method column is the name used by the BigDataCloud client libraries. Optional parameters are omitted unless you set them; the API applies its own defaults. `ip` is optional: omit it to use the address of the machine running this MCP server, not the end user's address. `asn-info-receiving-from` and `asn-info-transit-to` send `batchSize=10` and `offset=0` when you omit them.

| Group | Method | Endpoint | Docs |
|---|---|---|---|
| ipGeolocation | `getAsnInfo` | `/data/asn-info` | [docs](https://www.bigdatacloud.com/docs/ip-geolocation/asn-short-info-api) |
| ipGeolocation | `getCountryByIp` | `/data/country-by-ip` | [docs](https://www.bigdatacloud.com/docs/ip-geolocation/country-by-ip-address-api) |
| ipGeolocation | `getCountryInfo` | `/data/country-info` | [docs](https://www.bigdatacloud.com/docs/ip-geolocation/country-info-api) |
| ipGeolocation | `getHazardReport` | `/data/hazard-report` | [docs](https://www.bigdatacloud.com/docs/ip-geolocation/hazard-report-api) |
| ipGeolocation | `get` | `/data/ip-geolocation` | [docs](https://www.bigdatacloud.com/docs/ip-geolocation/ip-address-geolocation-api) |
| ipGeolocation | `getFull` | `/data/ip-geolocation-full` | [docs](https://www.bigdatacloud.com/docs/ip-geolocation/ip-address-geolocation-with-confidence-area-and-hazard-report-api) |
| ipGeolocation | `getWithConfidenceArea` | `/data/ip-geolocation-with-confidence` | [docs](https://www.bigdatacloud.com/docs/ip-geolocation/ip-address-geolocation-with-confidence-area-api) |
| ipGeolocation | `getNetworkByIp` | `/data/network-by-ip` | [docs](https://www.bigdatacloud.com/docs/ip-geolocation/network-by-ip-address-api) |
| ipGeolocation | `getTimezoneByIp` | `/data/timezone-by-ip` | [docs](https://www.bigdatacloud.com/docs/ip-geolocation/timezone-by-ip-address-api) |
| ipGeolocation | `getTimezoneByIanaId` | `/data/timezone-info` | [docs](https://www.bigdatacloud.com/docs/ip-geolocation/timezone-info-api) |
| ipGeolocation | `parseUserAgent` | `/data/user-agent-info` | [docs](https://www.bigdatacloud.com/docs/ip-geolocation/user-agent-parser-api) |
| ipGeolocation | `getUserRisk` | `/data/user-risk` | [docs](https://www.bigdatacloud.com/docs/ip-geolocation/user-risk-api) |
| networkEngineering | `getAsnInfoFull` | `/data/asn-info-full` | [docs](https://www.bigdatacloud.com/docs/network-engineering/asn-info-extended-api) |
| networkEngineering | `getReceivingFrom` | `/data/asn-info-receiving-from` | [docs](https://www.bigdatacloud.com/docs/network-engineering/asn-info-receiving-from) |
| networkEngineering | `getTransitTo` | `/data/asn-info-transit-to` | [docs](https://www.bigdatacloud.com/docs/network-engineering/asn-info-transit-to) |
| networkEngineering | `getAsnRankList` | `/data/asn-rank-list` | [docs](https://www.bigdatacloud.com/docs/network-engineering/asn-rank-list) |
| networkEngineering | `getBgpPrefixes` | `/data/prefixes-list` | [docs](https://www.bigdatacloud.com/docs/network-engineering/bgp-active-prefixes-api) |
| networkEngineering | `getAddressSpaceStatsIpv4` | `/data/address-space-stats-ipv4` | [docs](https://www.bigdatacloud.com/docs/network-engineering/ipv4-address-space-monitoring-api) |
| networkEngineering | `getNetworksByCidr` | `/data/network-by-cidr` | [docs](https://www.bigdatacloud.com/docs/network-engineering/networks-by-cidr-api) |
| networkEngineering | `getTorExitNodes` | `/data/tor-exit-nodes-list` | [docs](https://www.bigdatacloud.com/docs/network-engineering/tor-exit-nodes-geolocated-api) |
| verification | `verifyEmail` | `/data/email-verify` | [docs](https://www.bigdatacloud.com/docs/phone-email-verification/email-verify-api) |
| verification | `validatePhone` | `/data/phone-number-validate` | [docs](https://www.bigdatacloud.com/docs/phone-email-verification/phone-number-validation-api) |
| verification | `validatePhoneByIp` | `/data/phone-number-validate-by-ip` | [docs](https://www.bigdatacloud.com/docs/phone-email-verification/phone-number-validation-by-ip-address-api) |
| reverseGeocoding | `reverseGeocode` | `/data/reverse-geocode` | [docs](https://www.bigdatacloud.com/docs/reverse-geocoding/reverse-geocode-to-city-api) |
| reverseGeocoding | `reverseGeocodeWithTimezone` | `/data/reverse-geocode-with-timezone` | [docs](https://www.bigdatacloud.com/docs/reverse-geocoding/reverse-geocode-with-timezone) |
| reverseGeocoding | `getTimezoneByLocation` | `/data/timezone-by-location` | [docs](https://www.bigdatacloud.com/docs/reverse-geocoding/timezone-by-location-api) |

## Common recipes

Examples use `54.91.86.70`, ASN `AS14618`, the Adelaide coordinates `-34.93129, 138.59669`, and the ACMA fictional mobile `+61491570006` with country code `au`.

**Hazard report.** Call `hazard-report` with `{ "ip": "54.91.86.70" }`. Booleans such as `isAnycast` are true, false, or null. When a boolean is missing, treat it as null. This server does not turn a missing boolean into false. `ip-geolocation-full` returns the same object as `hazardReport`.

**Confidence area.** `ip-geolocation-full`, `ip-geolocation-with-confidence` and `asn-info-full` return `confidenceArea` as one flat list of `{ latitude, longitude }` points. Several polygons may be concatenated. A ring ends where a point repeats that ring’s first point. Split on that repeated point before drawing the area.

**Paging.** Call `asn-rank-list` with `{ "batchSize": 10, "offset": 0 }`, then increase `offset` by `batchSize`. `batchSize` above the documented maximum is rejected before the request (1000 for rank, prefix and Tor lists; 50 for ASN peer pages and `peersCap`; 20 for `subnetsBatchSize`). Sizes and `peersCap` must be at least 1. Offsets must be at least 0.

**Reverse geocoding.** Call `reverse-geocode` with `{ "latitude": -34.93129, "longitude": 138.59669 }`. Latitude must be between -90 and 90, and longitude between -180 and 180.

## Errors

A failed tool usually returns `isError: true` and a JSON object. The API key is never part of it, not even a prefix. A value of the wrong JSON type (a string where a number is required) is rejected by the tool schema first. That result is plain text beginning `MCP error -32602`, not the JSON object below, so guard `JSON.parse`. An out-of-range number that reaches this server, such as a latitude above 90 or `depthLimit` of 0, is `Configuration`.

| kind | When |
|---|---|
| `Configuration` | No API key, or an argument rejected before the request |
| `InvalidKey` | 403 whose description is the generic text "access denied or your quota limit has been exceeded" (missing, invalid, blacklisted or not-entitled key) |
| `QuotaExceeded` | 403 whose description contains both "monthly" and "reached" |
| `AccessDenied` | Any other 403. The word "quota" on its own is not a quota failure |
| `NotFound` | 404 |
| `InvalidRequest` | 400, 401, 405, 429 and any other 4xx that is not 403 or 404. A bad coordinate, too many items or an invalid IP address is HTTP 400 |
| `Server` | 5xx after retries, a 2xx body that is empty or not JSON (`The response was not JSON`), JSON that is not an object (`The response was not a JSON object`), or an unexpected redirect |
| `Network` | Connection failure or timeout. A cancelled call is not retried |

```js
let body;
try {
  body = JSON.parse(result.content[0].text);
} catch {
  console.error(result.content[0].text);
  return;
}
if (body.kind === "QuotaExceeded") console.error(body.description);
else if (body.kind) console.error(body.kind, body.status, body.path);
else console.log(body.country?.name, body.location?.city);
```

Only idempotent GET requests are retried, and only on a network error, a timeout, or any HTTP 5xx status. The wait is exponential with jitter. The default is three attempts. 429 and every other 4xx are not retried. A redirect is a `Server` error with the message `unexpected redirect` and is not retried, so the API key is not sent to another host.

## Raw and extra fields

The tool result is the API JSON, unchanged. A field this server does not name, including one added later, is still in that JSON. Read it from the object where the API placed it:

```js
const body = JSON.parse(result.content[0].text);
console.log(body.zzUnknownFutureField);
```

Hazard booleans and counts are modelled as nullable. The response text is still the original JSON, so a null stays null.

## GraphQL

GraphQL is available in the Python and .NET client libraries. This server exposes the same public data through the REST tools above.

## Versioning and changelog

Versions follow [Semantic Versioning](https://semver.org/). The version in `package.json` is the only copy; the `User-Agent` header (`bigdatacloud-mcp/<version>`) reads it from there. Changes are listed in [CHANGELOG.md](./CHANGELOG.md).

## Support and licence

Questions: [support@bigdatacloud.com](mailto:support@bigdatacloud.com). API reference: [bigdatacloud.com/docs](https://www.bigdatacloud.com/docs).

Licence: MIT. See [LICENSE](./LICENSE).

IP geolocation is covered by US Patent 11,792,110 B2.

## Contributing

```bash
npm ci
npm run lint
npm test
npm run check
npm pack --dry-run
```

`npm test` runs the mocked suite. It needs Node.js 22.18 or newer, because the test runner type-strips TypeScript. The published server runs on Node.js 22 or newer. Live calls run only when `BIGDATACLOUD_API_KEY` is set, and are skipped when it is absent. `npm run check` is the endpoint coverage check and needs Python 3, as does `npm run generate`. `npm pack --dry-run` builds the package and lists its contents. Tests run before `npm publish`, not during pack. Publishing is a separate workflow and is not part of this command.
