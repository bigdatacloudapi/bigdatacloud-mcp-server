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

function assertApiKey(apiKey: string): string {
  const trimmed = apiKey.trim();
  if (!trimmed) {
    throw new BdcError({
      kind: "Configuration",
      message:
        "Set the BIGDATACLOUD_API_KEY environment variable. Create a key at https://www.bigdatacloud.com/signup",
    });
  }
  for (const char of trimmed) {
    const code = char.charCodeAt(0);
    if (code < 0x21 || code > 0x7e) {
      throw new BdcError({
        kind: "Configuration",
        message: "BIGDATACLOUD_API_KEY contains a character that is not allowed",
      });
    }
  }
  return trimmed;
}

function isLoopback(hostname: string): boolean {
  return hostname === "localhost" || hostname === "127.0.0.1" || hostname === "::1" || hostname === "[::1]";
}

/** https is required. http is allowed only for loopback, so tests can use a local socket. */
export function assertBaseUrl(raw: string): string {
  let url: URL;
  try {
    url = new URL(raw);
  } catch {
    throw new BdcError({
      kind: "Configuration",
      message: "The API base URL must include a scheme",
    });
  }
  const loopback = isLoopback(url.hostname);
  if (url.protocol !== "https:" && !(url.protocol === "http:" && loopback)) {
    throw new BdcError({
      kind: "Configuration",
      message: "The API base URL must use https, or http on a loopback host",
    });
  }
  return raw.replace(/\/+$/, "");
}

function retryable(error: BdcError): boolean {
  if (error.kind === "Network") return true;
  return (
    error.kind === "Server" &&
    typeof error.status === "number" &&
    error.status >= 500 &&
    error.status <= 599
  );
}

function isRedirect(response: Response): boolean {
  return response.type === "opaqueredirect" || (response.status >= 300 && response.status < 400);
}

/** A 2xx body must be a JSON object. Empty and non-JSON text are rejected, as are null, arrays and primitives. */
function assertJsonDocument(body: string): void {
  if (body.trim() === "") throw new Error("empty");
  let parsed: unknown;
  try {
    parsed = JSON.parse(body);
  } catch {
    throw new Error("not-json");
  }
  if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
    throw new Error("not-object");
  }
}

/**
 * Read the body under the same abort signal as the request, so a stall after
 * the headers still ends when the attempt times out.
 */
async function readText(response: Response, signal: AbortSignal): Promise<string> {
  if (signal.aborted) {
    throw signal.reason instanceof Error ? signal.reason : new Error("The request was cancelled");
  }
  const stream = response.body;
  if (!stream) return response.text();
  const reader = stream.getReader();
  const decoder = new TextDecoder();
  let text = "";
  const cancel = () => {
    reader.cancel(signal.reason).catch(() => {});
  };
  signal.addEventListener("abort", cancel, { once: true });
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (value) text += decoder.decode(value, { stream: true });
    }
    text += decoder.decode();
    return text;
  } finally {
    signal.removeEventListener("abort", cancel);
  }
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
    this.#apiKey = assertApiKey(options.apiKey);
    this.#baseUrl = assertBaseUrl(options.baseUrl ?? API_BASE_URL);
    this.#timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
    this.#maxRetries = options.maxRetries ?? DEFAULT_MAX_RETRIES;
    this.#fetchImpl = options.fetchImpl ?? fetch;
    this.#sleep = options.sleep ?? ((ms) => new Promise((resolve) => setTimeout(resolve, ms)));
    this.#random = options.random ?? Math.random;
    this.#userAgent =
      options.userAgent ?? `bigdatacloud-mcp/${PACKAGE_VERSION} (node/${process.version})`;
  }

  /** Hide the key from inspect and JSON. The field is private as well. */
  [Symbol.for("nodejs.util.inspect.custom")](): string {
    return `BdcClient { baseUrl: ${this.#baseUrl} }`;
  }

  toJSON(): { baseUrl: string } {
    return { baseUrl: this.#baseUrl };
  }

  /**
   * GET a public /data/ path and return the response body unchanged.
   * Unknown JSON fields are preserved because the body is not remodelled.
   * `signal` aborts the whole call, including retries.
   */
  async request(
    path: string,
    params: Record<string, QueryValue | undefined> = {},
    signal?: AbortSignal,
  ): Promise<string> {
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
    const cancelled = () =>
      new BdcError({ kind: "Network", message: "The request was cancelled", path });

    for (let attempt = 0; attempt < attempts; attempt++) {
      if (signal?.aborted) throw cancelled();
      const attemptSignal = signal
        ? AbortSignal.any([AbortSignal.timeout(this.#timeoutMs), signal])
        : AbortSignal.timeout(this.#timeoutMs);
      try {
        const response = await this.#fetchImpl(url, {
          method: "GET",
          headers: {
            Accept: "application/json",
            "User-Agent": this.#userAgent,
            "x-bdc-key": this.#apiKey,
          },
          // manual: do not follow, so the key is not sent to another host.
          redirect: "manual",
          signal: attemptSignal,
        });
        const body = await readText(response, attemptSignal);
        if (isRedirect(response)) {
          throw new BdcError({
            kind: "Server",
            status: response.status >= 300 && response.status < 400 ? response.status : undefined,
            message: "unexpected redirect",
            path,
            body: redactSecret(body, this.#apiKey).slice(0, 8000),
          });
        }
        if (response.ok) {
          try {
            assertJsonDocument(body);
          } catch (err) {
            const notObject = err instanceof Error && err.message === "not-object";
            throw new BdcError({
              kind: "Server",
              status: response.status,
              message: notObject ? "The response was not a JSON object" : "The response was not JSON",
              path,
              body: redactSecret(body, this.#apiKey).slice(0, 8000),
            });
          }
          return body;
        }

        const description = redactSecret(readErrorDescription(body), this.#apiKey);
        const error = new BdcError({
          kind: classifyStatus(response.status, description),
          status: response.status,
          description,
          path,
          body: redactSecret(body, this.#apiKey).slice(0, 8000),
        });
        if (!retryable(error) || attempt === attempts - 1) throw error;
        lastError = error;
      } catch (err) {
        if (signal?.aborted) throw cancelled();
        if (err instanceof BdcError) {
          if (!retryable(err) || attempt === attempts - 1) throw err;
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
      if (signal?.aborted) throw cancelled();
      await this.#sleep(delayFor(attempt, this.#random));
    }

    throw (
      lastError ??
      new BdcError({ kind: "Network", message: "The network request failed", path })
    );
  }
}
