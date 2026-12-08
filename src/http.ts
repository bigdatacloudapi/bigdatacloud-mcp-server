import { ENDPOINTS } from "./catalogue.generated.ts";
import {
  BdcError,
  classifyStatus,
  readErrorDescription,
  redactSecret,
} from "./errors.ts";
import { PACKAGE_VERSION } from "./version.ts";
import type { QueryValue } from "./params.ts";

export const API_BASE_URL = "https://api-bdc.net";
export const DEFAULT_TIMEOUT_MS = 30_000;
/** Extra attempts after the first request. The default of 2 means three attempts. */
export const DEFAULT_MAX_RETRIES = 2;

const ALLOWED_PATHS = new Set(ENDPOINTS.map((endpoint) => endpoint.path));
const RETRY_STATUSES = new Set([500, 502, 503, 504]);

export interface BdcClientOptions {
  apiKey: string;
  baseUrl?: string;
  timeoutMs?: number;
  maxRetries?: number;
  fetchImpl?: typeof fetch;
  sleep?: (ms: number) => Promise<void>;
  random?: () => number;
  userAgent?: string;
}

function delayFor(attempt: number, random: () => number): number {
  const base = Math.min(8000, 200 * 2 ** attempt);
  return Math.round(base * (0.5 + 0.5 * random()));
}

/**
 * Keyed REST client. The key is sent only in the x-bdc-key header.
 * `request` accepts a path under /data/ that is one of the public endpoints.
 */
export class BdcClient {
  readonly #apiKey: string;
  readonly #baseUrl: string;
  readonly #timeoutMs: number;
  readonly #maxRetries: number;
  readonly #fetchImpl: typeof fetch;
  readonly #sleep: (ms: number) => Promise<void>;
  readonly #random: () => number;
  readonly #userAgent: string;

  constructor(options: BdcClientOptions) {
    const apiKey = options.apiKey.trim();
    if (!apiKey) {
      throw new BdcError({
        kind: "Configuration",
        message:
          "Set the BIGDATACLOUD_API_KEY environment variable. Create a key at https://www.bigdatacloud.com/signup",
      });
    }
    this.#apiKey = apiKey;
    this.#baseUrl = (options.baseUrl ?? API_BASE_URL).replace(/\/+$/, "");
    this.#timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
    this.#maxRetries = options.maxRetries ?? DEFAULT_MAX_RETRIES;
    this.#fetchImpl = options.fetchImpl ?? fetch;
    this.#sleep = options.sleep ?? ((ms) => new Promise((resolve) => setTimeout(resolve, ms)));
    this.#random = options.random ?? Math.random;
    this.#userAgent =
      options.userAgent ?? `bigdatacloud-mcp/${PACKAGE_VERSION} (node/${process.version})`;
  }

  /**
   * GET a public /data/ path and return the response body unchanged.
   * Unknown JSON fields are preserved because the body is not remodelled.
   */
  async request(path: string, params: Record<string, QueryValue | undefined> = {}): Promise<string> {
    if (!path.startsWith("/data/") || path.includes("?") || path.includes("#") || path.includes("..")) {
      throw new BdcError({
        kind: "Configuration",
        message: "Only public /data/ paths can be requested",
        path,
      });
    }
    if (!ALLOWED_PATHS.has(path)) {
      throw new BdcError({
        kind: "Configuration",
        message: "That path is not a public keyed endpoint",
        path,
      });
    }

    const url = new URL(path, this.#baseUrl);
    for (const [name, value] of Object.entries(params)) {
      if (value === undefined) continue;
      if (name === "key") {
        throw new BdcError({
          kind: "Configuration",
          message: "The API key is sent in a header",
          path,
        });
      }
      url.searchParams.set(name, String(value));
    }

    const attempts = this.#maxRetries + 1;
    let lastError: BdcError | undefined;

    for (let attempt = 0; attempt < attempts; attempt++) {
      try {
        const response = await this.#fetchImpl(url, {
          method: "GET",
          headers: {
            Accept: "application/json",
            "User-Agent": this.#userAgent,
            "x-bdc-key": this.#apiKey,
          },
          // Refuse redirects so the API key is not sent to another host.
          redirect: "error",
          signal: AbortSignal.timeout(this.#timeoutMs),
        });
        const body = await response.text();
        if (response.ok) return body;

        const description = redactSecret(readErrorDescription(body), this.#apiKey);
        const error = new BdcError({
          kind: classifyStatus(response.status, description),
          status: response.status,
          description,
          path,
          body: redactSecret(body, this.#apiKey).slice(0, 8000),
        });
        const retry = RETRY_STATUSES.has(response.status);
        if (!retry || attempt === attempts - 1) throw error;
        lastError = error;
      } catch (err) {
        if (err instanceof BdcError) {
          if (err.kind !== "Server" || attempt === attempts - 1) throw err;
          lastError = err;
        } else {
          const message = redactSecret(
            err instanceof Error ? err.message : "The network request failed",
            this.#apiKey,
          );
          const error = new BdcError({ kind: "Network", message, path });
          if (attempt === attempts - 1) throw error;
          lastError = error;
        }
      }
      await this.#sleep(delayFor(attempt, this.#random));
    }

    throw (
      lastError ??
      new BdcError({ kind: "Network", message: "The network request failed", path })
    );
  }
}
