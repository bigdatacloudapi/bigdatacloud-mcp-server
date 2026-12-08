# Changelog

All notable changes to `@bigdatacloudapi/mcp-server` are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project follows [Semantic Versioning](https://semver.org/).

## [2.0.0] - 2026-12-09

### Added

- `address-space-stats-ipv4`, the IPv4 address-space monitoring tool.
- Optional parameters that the public API accepts and this server previously omitted: `peersCap`, `sort`, `order`, `bogonsOnly`, `depthLimit`, `subnetsBatchSize` and `subnetsOffset`.
- Nullable hazard-report fields, including `isAnycast` (boolean or null). Unknown response fields are returned unchanged.
- Typed error kinds: `Configuration`, `InvalidKey`, `QuotaExceeded`, `AccessDenied`, `NotFound`, `InvalidRequest`, `Server` and `Network`.
- Retries with jitter for network errors and HTTP 500, 502, 503 and 504. The API key is sent only in the `x-bdc-key` header and is redacted from error text.
- Mocked tests for all 26 tools, plus live tests that run only when `BIGDATACLOUD_API_KEY` is set.
- GitHub Actions CI, Dependabot, and a release workflow gated by the `release` environment.
- MIT `LICENSE` file. The version string is read from `package.json`.

### Changed

- The server now exposes the 26 public keyed endpoints and nothing else. Tool names match the endpoint ids.
- `ip` is optional on every tool that accepts it. `countryCode` is required for `phone-number-validate`, matching the API.
- `utcReference` is an integer number of Unix seconds.
- `asn-info-receiving-from` and `asn-info-transit-to` send `batchSize=10` and `offset=0` when those arguments are omitted. Other optional parameters are omitted so the API can apply its own defaults.
- Supported Node.js releases are 22, 24 and 26.

### Deprecated

- `ip-hazard-report` → `hazard-report`
- `tor-exit-nodes` → `tor-exit-nodes-list`
- `timezone-by-iana-id` → `timezone-info`
- `asn-receiving-from` → `asn-info-receiving-from`
- `asn-transit-to` → `asn-info-transit-to`
- `bgp-prefixes` → `prefixes-list` (`isIPv4` is accepted on the alias and sent as `isv4`)
- `networks-by-cidr` → `network-by-cidr`

### Removed

- The `all-countries` tool. The countries list is not a public keyed endpoint.

### Fixed

- Quota and access failures are HTTP 403. Tool errors no longer describe 402 as a quota response.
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
