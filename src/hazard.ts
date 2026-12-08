/**
 * Documented hazardReport fields. Every boolean and number is nullable:
 * a missing value stays null and is never coerced to false or 0.
 * isAnycast is returned by the live API and is part of this model.
 * Unknown fields stay on `raw`.
 */
export interface HazardReport {
  isKnownAsTorServer: boolean | null;
  isKnownAsVpn: boolean | null;
  isKnownAsProxy: boolean | null;
  isSpamhausDrop: boolean | null;
  isSpamhausEdrop: boolean | null;
  isSpamhausAsnDrop: boolean | null;
  isBlacklistedUceprotect: boolean | null;
  isBlacklistedBlocklistDe: boolean | null;
  isKnownAsMailServer: boolean | null;
  mailServerDomain: string | null;
  isKnownAsPublicRouter: boolean | null;
  isBogon: boolean | null;
  isUnreachable: boolean | null;
  hostingLikelihood: number | null;
  isHostingAsn: boolean | null;
  isCellular: boolean | null;
  iCloudPrivateRelay: boolean | null;
  isAnycast: boolean | null;
}

export const HAZARD_FIELDS: readonly { name: keyof HazardReport; jsonType: string }[] = [
  { name: "isKnownAsTorServer", jsonType: "boolean | null" },
  { name: "isKnownAsVpn", jsonType: "boolean | null" },
  { name: "isKnownAsProxy", jsonType: "boolean | null" },
  { name: "isSpamhausDrop", jsonType: "boolean | null" },
  { name: "isSpamhausEdrop", jsonType: "boolean | null" },
  { name: "isSpamhausAsnDrop", jsonType: "boolean | null" },
  { name: "isBlacklistedUceprotect", jsonType: "boolean | null" },
  { name: "isBlacklistedBlocklistDe", jsonType: "boolean | null" },
  { name: "isKnownAsMailServer", jsonType: "boolean | null" },
  { name: "mailServerDomain", jsonType: "string | null" },
  { name: "isKnownAsPublicRouter", jsonType: "boolean | null" },
  { name: "isBogon", jsonType: "boolean | null" },
  { name: "isUnreachable", jsonType: "boolean | null" },
  { name: "hostingLikelihood", jsonType: "integer | null" },
  { name: "isHostingAsn", jsonType: "boolean | null" },
  { name: "isCellular", jsonType: "boolean | null" },
  { name: "iCloudPrivateRelay", jsonType: "boolean | null" },
  { name: "isAnycast", jsonType: "boolean | null" },
];

export interface HazardReportView {
  fields: HazardReport;
  /** The object as parsed, including any field this model does not name. */
  raw: Record<string, unknown>;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function asBoolean(value: unknown): boolean | null {
  return typeof value === "boolean" ? value : null;
}

function asString(value: unknown): string | null {
  return typeof value === "string" ? value : null;
}

function asNumber(value: unknown): number | null {
  return typeof value === "number" && Number.isFinite(value) ? value : null;
}

export function hazardFieldSummary(): string {
  const listed = HAZARD_FIELDS.map((field) => `${field.name} (${field.jsonType})`).join(", ");
  return `Documented hazard fields, each nullable: ${listed}. The JSON is returned unchanged, so any further field is kept.`;
}

/** Read a hazard report without dropping unknown fields or inventing false/0. */
export function readHazardReport(value: unknown): HazardReportView {
  const raw = isRecord(value) ? { ...value } : {};
  const fields: HazardReport = {
    isKnownAsTorServer: asBoolean(raw.isKnownAsTorServer),
    isKnownAsVpn: asBoolean(raw.isKnownAsVpn),
    isKnownAsProxy: asBoolean(raw.isKnownAsProxy),
    isSpamhausDrop: asBoolean(raw.isSpamhausDrop),
    isSpamhausEdrop: asBoolean(raw.isSpamhausEdrop),
    isSpamhausAsnDrop: asBoolean(raw.isSpamhausAsnDrop),
    isBlacklistedUceprotect: asBoolean(raw.isBlacklistedUceprotect),
    isBlacklistedBlocklistDe: asBoolean(raw.isBlacklistedBlocklistDe),
    isKnownAsMailServer: asBoolean(raw.isKnownAsMailServer),
    mailServerDomain: asString(raw.mailServerDomain),
    isKnownAsPublicRouter: asBoolean(raw.isKnownAsPublicRouter),
    isBogon: asBoolean(raw.isBogon),
    isUnreachable: asBoolean(raw.isUnreachable),
    hostingLikelihood: asNumber(raw.hostingLikelihood),
    isHostingAsn: asBoolean(raw.isHostingAsn),
    isCellular: asBoolean(raw.isCellular),
    iCloudPrivateRelay: asBoolean(raw.iCloudPrivateRelay),
    isAnycast: asBoolean(raw.isAnycast),
  };
  return { fields, raw };
}
