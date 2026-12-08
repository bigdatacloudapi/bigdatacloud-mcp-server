/** Previous MCP tool names. Each one calls the canonical endpoint. */
export interface DeprecatedAlias {
  /** @deprecated Previous tool name. */
  name: string;
  endpointId: string;
  note: string;
}

/**
 * @deprecated These names remain so existing clients keep working.
 * Prefer the endpoint id, which is the canonical tool name.
 */
export const DEPRECATED_ALIASES: readonly DeprecatedAlias[] = [
  {
    name: "ip-hazard-report",
    endpointId: "hazard-report",
    note: "Call hazard-report.",
  },
  {
    name: "tor-exit-nodes",
    endpointId: "tor-exit-nodes-list",
    note: "Call tor-exit-nodes-list.",
  },
  {
    name: "timezone-by-iana-id",
    endpointId: "timezone-info",
    note: "Call timezone-info.",
  },
  {
    name: "asn-receiving-from",
    endpointId: "asn-info-receiving-from",
    note: "Call asn-info-receiving-from.",
  },
  {
    name: "asn-transit-to",
    endpointId: "asn-info-transit-to",
    note: "Call asn-info-transit-to.",
  },
  {
    name: "bgp-prefixes",
    endpointId: "prefixes-list",
    note: "Call prefixes-list. isIPv4 is accepted on this alias and sent as isv4.",
  },
  {
    name: "networks-by-cidr",
    endpointId: "network-by-cidr",
    note: "Call network-by-cidr.",
  },
];

/** Map a deprecated argument onto the canonical wire name, then drop the old name. */
export function mapAliasArgs(aliasName: string, args: Record<string, unknown>): Record<string, unknown> {
  if (aliasName !== "bgp-prefixes") return args;
  const { isIPv4, ...rest } = args;
  if (rest.isv4 === undefined && typeof isIPv4 === "boolean") {
    rest.isv4 = isIPv4;
  }
  return rest;
}
