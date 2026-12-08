import type { CatalogueEndpoint } from "./catalogue.ts";
import { BdcError } from "./errors.ts";

export type QueryValue = string | number | boolean;

const PAGING_BATCH_SIZE = 10;
const PAGING_OFFSET = 0;

function configError(endpoint: CatalogueEndpoint, message: string): BdcError {
  return new BdcError({ kind: "Configuration", message, path: endpoint.path });
}

function requireNumber(endpoint: CatalogueEndpoint, name: string, value: unknown): number {
  if (typeof value !== "number" || !Number.isFinite(value)) {
    throw configError(endpoint, `${name} must be a number`);
  }
  return value;
}

/**
 * Build the query string from caller arguments.
 * Optional parameters are omitted unless the caller set them.
 * The two required paging endpoints send batchSize=10 and offset=0 when omitted.
 */
export function buildParams(
  endpoint: CatalogueEndpoint,
  args: Record<string, unknown>,
): Record<string, QueryValue> {
  const out: Record<string, QueryValue> = {};

  for (const param of endpoint.params) {
    let value = args[param.name];
    const missing = value === undefined || value === null || value === "";
    if (missing && endpoint.requiredPaging && (param.name === "batchSize" || param.name === "offset")) {
      value = param.name === "batchSize" ? PAGING_BATCH_SIZE : PAGING_OFFSET;
    } else if (missing) {
      continue;
    }

    if (param.type === "string") {
      if (typeof value !== "string") throw configError(endpoint, `${param.name} must be a string`);
      const trimmed = value.trim();
      if (trimmed.length === 0) {
        if (param.required) throw configError(endpoint, `${param.name} is required`);
        continue;
      }
      out[param.name] = trimmed;
      continue;
    }

    if (param.type === "boolean") {
      if (typeof value !== "boolean") throw configError(endpoint, `${param.name} must be a boolean`);
      out[param.name] = value;
      continue;
    }

    const numeric = requireNumber(endpoint, param.name, value);
    if (param.type === "integer" && !Number.isInteger(numeric)) {
      throw configError(endpoint, `${param.name} must be an integer`);
    }
    if (param.name === "latitude" && (numeric < -90 || numeric > 90)) {
      throw configError(endpoint, "latitude must be between -90 and 90");
    }
    if (param.name === "longitude" && (numeric < -180 || numeric > 180)) {
      throw configError(endpoint, "longitude must be between -180 and 180");
    }
    if (typeof param.min === "number" && numeric < param.min) {
      throw configError(endpoint, `${param.name} must be at least ${param.min}`);
    }
    if (typeof param.max === "number" && numeric > param.max) {
      throw configError(endpoint, `${param.name} must be at most ${param.max}`);
    }
    out[param.name] = numeric;
  }

  for (const param of endpoint.params) {
    if (param.required && !(param.name in out)) {
      throw configError(endpoint, `${param.name} is required`);
    }
  }

  return out;
}
