/**
 * Stable error kinds for every failed tool call.
 * The API key is never included in a message, description or body.
 */
export type ErrorKind =
  | "Configuration"
  | "InvalidKey"
  | "QuotaExceeded"
  | "AccessDenied"
  | "NotFound"
  | "InvalidRequest"
  | "Server"
  | "Network";

export interface BdcErrorInit {
  kind: ErrorKind;
  message?: string;
  status?: number;
  description?: string;
  path?: string;
  body?: string;
}

export interface BdcErrorJson {
  kind: ErrorKind;
  status: number | null;
  description: string | null;
  path: string | null;
  body: string | null;
  message: string;
}

function defaultMessage(init: BdcErrorInit): string {
  const parts = [`BigDataCloud ${init.kind}`];
  if (init.path) parts.push(`on ${init.path}`);
  if (typeof init.status === "number") parts.push(`(${init.status})`);
  const detail = init.description || init.message;
  if (detail) parts.push(detail);
  return parts.join(" ");
}

export class BdcError extends Error {
  readonly kind: ErrorKind;
  readonly status?: number;
  readonly description?: string;
  readonly path?: string;
  readonly body?: string;

  constructor(init: BdcErrorInit) {
    super(init.message ?? defaultMessage(init));
    this.name = "BdcError";
    this.kind = init.kind;
    this.status = init.status;
    this.description = init.description;
    this.path = init.path;
    this.body = init.body;
  }

  toJSON(): BdcErrorJson {
    return {
      kind: this.kind,
      status: this.status ?? null,
      description: this.description ?? null,
      path: this.path ?? null,
      body: this.body ?? null,
      message: this.message,
    };
  }
}

/**
 * Classify an HTTP status. For 403, a quota/limit/exceeded description wins over
 * an access-denied description, because the public docs sentence contains both.
 * 401 is documented on some endpoints and is treated as an authorisation failure.
 * 402 is not a documented quota signal.
 */
export function classifyStatus(status: number, description: string): ErrorKind {
  if (status === 404) return "NotFound";
  if (status === 400 || status === 405) return "InvalidRequest";
  if (status === 403 || status === 401) {
    const text = description.toLowerCase();
    if (/quota|limit|exceed/.test(text)) return "QuotaExceeded";
    if (/key|unauthori|access denied/.test(text)) return "InvalidKey";
    if (status === 401) return "InvalidKey";
    return "AccessDenied";
  }
  if (status >= 500) return "Server";
  return "InvalidRequest";
}

export function readErrorDescription(body: string): string {
  try {
    const parsed = JSON.parse(body) as { description?: unknown; message?: unknown };
    if (typeof parsed.description === "string" && parsed.description.length > 0) {
      return parsed.description;
    }
    if (typeof parsed.message === "string" && parsed.message.length > 0) {
      return parsed.message;
    }
  } catch {
    // The body is not JSON. Fall through to the raw text.
  }
  return body.slice(0, 500);
}

/** Replace the key with its first four characters. A short key is removed entirely. */
export function redactSecret(text: string, secret: string): string {
  if (!secret || !text.includes(secret)) return text;
  const shown = secret.length <= 4 ? "****" : `${secret.slice(0, 4)}…`;
  return text.split(secret).join(shown);
}
