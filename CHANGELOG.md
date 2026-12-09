# Changelog

All notable changes to `@bigdatacloudapi/mcp-server` are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project follows [Semantic Versioning](https://semver.org/).

## [2.0.0] - 2026-12-09

### Breaking

- Error results changed shape. Version 1.x returned `{error, statusCode, details}` with `isError` false. Version 2.0 returns typed JSON with `isError: true`.
- Node.js 18 is no longer supported. The engine requirement moved from `>=18` to `>=22`.

### Added

- `address-space-stats-ipv4`, the IPv4 address-space monitoring tool.
- Optional parameters that the public API accepts and this server previously omitted: `peersCap`, `sort`, `order`, `bogonsOnly`, `depthLimit`, `subnetsBatchSize` and `subnetsOffset`.
- Nullable hazard-report fields, including `isAnycast` (boolean or null). Unknown response fields are returned unchanged.
- Typed error kinds: `Configuration`, `InvalidKey`, `QuotaExceeded`, `AccessDenied`, `NotFound`, `InvalidRequest`, `Server` and `Network`.
- Retries with jitter for network errors, timeouts and every HTTP 5xx status. The default is three attempts. The API key is sent only in the `x-bdc-key` header and is replaced with `[redacted]` in error text.
- Mocked tests for all 26 tools, plus live tests that run only when `BIGDATACLOUD_API_KEY` is set.
- GitHub Actions CI, Dependabot, and a release workflow gated by the `release` environment.
- MIT `LICENSE` file. The version string is read from `package.json`.

### Changed

- The server now exposes the 26 public keyed endpoints and nothing else. Tool names match the endpoint ids.
- `ip` is optional on every tool that accepts it. `countryCode` is required for `phone-number-validate`, matching the API.
- `utcReference` is an integer number of Unix seconds.
- `asn-info-receiving-from` and `asn-info-transit-to` send `batchSize=10` and `offset=0` when those arguments are omitted. Other optional parameters are omitted so the API can apply its own defaults.
- Supported Node.js releases are 22, 24 and 26.
- The phone example is the ACMA fictional mobile `+61491570006` with country code `au`. The same number is used when an IP address supplies the country.

### Removed

- The `all-countries` tool. The countries list is not a public keyed endpoint.
- Previous tool names. Call the current name:
  - `ip-hazard-report` is now `hazard-report`
  - `tor-exit-nodes` is now `tor-exit-nodes-list`
  - `timezone-by-iana-id` is now `timezone-info`
  - `asn-receiving-from` is now `asn-info-receiving-from`
  - `asn-transit-to` is now `asn-info-transit-to`
  - `bgp-prefixes` is now `prefixes-list` (`isIPv4` is not accepted; use `isv4`)
  - `networks-by-cidr` is now `network-by-cidr`

### Fixed

- HTTP 403 is `QuotaExceeded` only when the description contains both "monthly" and "reached". The generic "access denied or your quota limit has been exceeded" description is `InvalidKey`. Any other 403 is `AccessDenied`. HTTP 401 is `InvalidRequest`. Tool errors no longer describe 402 as a quota response.
- The server starts when an MCP client launches it through the npm bin symlink.
- Redirects are not followed. A 3xx response is a `Server` error (`unexpected redirect`) and is not retried, so the `x-bdc-key` header is not sent to another host.
- A 2xx body that is empty or not JSON is a `Server` error (`The response was not JSON`). JSON null, an array or a primitive is a `Server` error (`The response was not a JSON object`). A JSON object is still returned as the original text, so large integers stay exact.
- `prefixes-list` uses the wire parameter `isv4`. Omitting it no longer forces `true`.

### Security

- The API key is no longer appended to the query string.
- Zod is 4.6.6 or newer, which closes the memory-exhaustion advisory in older 3.x releases.

## [1.1.0] - 2026-04-12

### Added

Eleven tools, for 26 tools in total at that release: `country-info`, `all-countries`, `user-risk`, `timezone-by-iana-id`, `phone-number-validate-by-ip`, `asn-info-full`, `asn-receiving-from`, `asn-transit-to`, `bgp-prefixes`, `networks-by-cidr` and `asn-rank-list`.

## [1.0.0] - 2026-04-10

### Added

Initial release with 15 tools for IP geolocation, reverse geocoding, network, time zone, phone and email, user agent, and hazard data.
