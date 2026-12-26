import { gzip } from "node:zlib";
import { promisify } from "node:util";

const gzipAsync = promisify(gzip);

/**
 * Response compression with `Accept-Encoding` content negotiation
 * (RFC 9110 §12.5.3), declared per route or gateway-wide and
 * resolved once at construction.
 *
 *   compression: {
 *     minBytes: 1024,        // smaller bodies stay identity
 *     level: 6,              // zlib level 0-9
 *     contentTypes: ["application/json", "text/*"],
 *   }
 *
 * Negotiation semantics, pinned by behavior tests:
 *
 * - No `Accept-Encoding` header means the gateway does not compress
 *   unprompted: identity. An empty header means identity is the
 *   only acceptable coding.
 * - `gzip` (and its legacy alias `x-gzip`) is honored with its
 *   q-value; `*` supplies the q-value for codings not listed.
 *   Identity is acceptable unless excluded by `identity;q=0` or by
 *   `*;q=0` with no explicit `identity` entry. Q-values are honored
 *   as preferences: gzip is chosen only when its q is at least
 *   identity's (a tie goes to gzip, the server preference), so
 *   `gzip;q=0.5` alone yields identity, while the browser-typical
 *   `gzip, deflate, br` yields gzip. Malformed entries (bad token,
 *   q outside 0-1 or with more than three decimals) are ignored,
 *   never guessed at.
 * - When neither gzip nor identity is acceptable (`identity;q=0`
 *   with no acceptable gzip, e.g. a brotli-only client refusing
 *   identity), the gateway answers `406 ENCODING_NOT_ACCEPTABLE`
 *   after authentication/permission/version gates and before
 *   idempotency replay, cache, quota, breaker, bucket, and the
 *   upstream — a refused representation never executes a POST.
 * - Eligibility is judged on the actual response: no-body statuses
 *   (1xx/204/304), `HEAD`, already-encoded bodies, upstream
 *   `Cache-Control: no-transform`, `206`/`Content-Range` partial
 *   content, and `Set-Cookie` responses (BREACH hygiene, with the
 *   named override `compressSetCookieResponses`) are never
 *   transformed, each counted by name. Below-`minBytes` bodies and
 *   non-allowlisted content types stay identity — unless identity
 *   was refused, in which case those two optimizations yield and
 *   the body is gzipped anyway; if a hard exclusion still blocks
 *   transformation while identity is refused, the answer is 406
 *   rather than a representation the client refused.
 * - A transformed response carries `Content-Encoding: gzip`, a
 *   merged `Vary: Accept-Encoding`, a corrected `Content-Length`,
 *   a weakened `ETag` (the compressed representation is not
 *   byte-identical, so a strong validator must not survive), and
 *   no stale `Content-MD5`/digest/`Accept-Ranges` headers. The
 *   gateway owns compression on enabled routes: the upstream is
 *   asked for `Accept-Encoding: identity`, so it never
 *   double-compresses, and cache/idempotency stores keep the
 *   identity body, compressed fresh per request.
 *
 * Honest boundary: gzip only — no brotli/deflate (a client offering
 * only those gets identity, or 406 if it also refuses identity).
 * Compression runs on the whole buffered body (the gateway is
 * store-and-forward everywhere), so there is no streaming; the
 * zlib work itself is async and does not block the event loop.
 * `Set-Cookie` exclusion is BREACH hygiene, not a proof: routes
 * reflecting attacker input next to secrets in the same body
 * should not enable compression at all.
 */

export interface CompressionConfig {
  /**
   * Master switch. Default true when the config object is present.
   * `enabled: false` on a route opts it out of a gateway-wide
   * default; other fields alongside `enabled: false` are rejected
   * as dead config.
   */
  enabled?: boolean;
  /** Bodies smaller than this many bytes stay identity. Default 1024. */
  minBytes?: number;
  /** zlib compression level, integer 0-9. Default 6. */
  level?: number;
  /**
   * Compressible content types, replacing the defaults. Entries are
   * exact (`application/json`), type wildcards (`text/*`), or
   * structured-syntax suffixes (`*+json`). Matching ignores
   * parameters (`; charset=utf-8`) and case.
   */
  contentTypes?: string[];
  /**
   * Explicit override: compress responses carrying `Set-Cookie`.
   * Default false (BREACH hygiene).
   */
  compressSetCookieResponses?: boolean;
}

/** A validated compression policy with defaults applied. */
export interface ResolvedCompressionPolicy {
  minBytes: number;
  level: number;
  /** Lowercase, deduplicated, declaration order. */
  contentTypes: string[];
  compressSetCookieResponses: boolean;
}

export class CompressionConfigError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "CompressionConfigError";
  }
}

/** Content types compressed when a policy does not declare its own. */
export const DEFAULT_COMPRESSIBLE_CONTENT_TYPES: readonly string[] = [
  "text/*",
  "application/json",
  "*+json",
  "application/xml",
  "*+xml",
  "application/javascript",
  "application/x-javascript",
  "application/x-www-form-urlencoded",
  "image/svg+xml",
];

const KNOWN_KEYS = new Set([
  "enabled",
  "minBytes",
  "level",
  "contentTypes",
  "compressSetCookieResponses",
]);

const CONTENT_TYPE_PATTERN =
  /^(?:\*\+[a-z0-9][a-z0-9!#$&^_.+-]*|[a-z0-9][a-z0-9!#$&^_.+-]*\/(?:\*|[a-z0-9][a-z0-9!#$&^_.+-]*))$/;

/**
 * Merge gateway-wide and per-route compression config into one
 * policy, or `undefined` when compression is off for the route.
 * Route fields win; `contentTypes` replaces rather than extends.
 */
export function resolveCompressionPolicy(
  gatewayConfig: CompressionConfig | undefined,
  routeConfig: CompressionConfig | undefined,
  where: string,
): ResolvedCompressionPolicy | undefined {
  for (const [cfg, label] of [
    [gatewayConfig, "gateway compression"],
    [routeConfig, where],
  ] as const) {
    if (cfg === undefined) continue;
    if (typeof cfg !== "object" || cfg === null || Array.isArray(cfg)) {
      throw new CompressionConfigError(`${label}: compression must be an object`);
    }
    for (const key of Object.keys(cfg)) {
      if (!KNOWN_KEYS.has(key)) {
        throw new CompressionConfigError(`${label}: unknown compression option "${key}"`);
      }
    }
    if (cfg.enabled !== undefined && typeof cfg.enabled !== "boolean") {
      throw new CompressionConfigError(`${label}: enabled must be a boolean`);
    }
    if (cfg.enabled === false && Object.keys(cfg).length > 1) {
      throw new CompressionConfigError(
        `${label}: enabled: false must stand alone (other options would be dead config)`,
      );
    }
  }
  if (gatewayConfig === undefined && routeConfig === undefined) return undefined;
  if (routeConfig?.enabled === false) return undefined;
  if (routeConfig === undefined && gatewayConfig?.enabled === false) return undefined;

  const merged: CompressionConfig = { ...gatewayConfig, ...routeConfig };
  const minBytes = merged.minBytes ?? 1024;
  if (!Number.isInteger(minBytes) || minBytes < 0) {
    throw new CompressionConfigError(`${where}: minBytes must be an integer >= 0`);
  }
  const level = merged.level ?? 6;
  if (!Number.isInteger(level) || level < 0 || level > 9) {
    throw new CompressionConfigError(`${where}: level must be an integer in 0-9`);
  }
  let contentTypes = [...DEFAULT_COMPRESSIBLE_CONTENT_TYPES];
  if (merged.contentTypes !== undefined) {
    if (!Array.isArray(merged.contentTypes) || merged.contentTypes.length === 0) {
      throw new CompressionConfigError(
        `${where}: contentTypes must be a non-empty array of content type patterns`,
      );
    }
    contentTypes = [];
    for (const raw of merged.contentTypes) {
      if (typeof raw !== "string" || raw.length === 0) {
        throw new CompressionConfigError(
          `${where}: contentTypes entries must be non-empty strings`,
        );
      }
      const pattern = raw.trim().toLowerCase();
      if (!CONTENT_TYPE_PATTERN.test(pattern)) {
        throw new CompressionConfigError(
          `${where}: invalid contentTypes pattern "${raw}" (want "type/subtype", "type/*", or "*+suffix")`,
        );
      }
      if (!contentTypes.includes(pattern)) contentTypes.push(pattern);
    }
  }
  if (
    merged.compressSetCookieResponses !== undefined &&
    typeof merged.compressSetCookieResponses !== "boolean"
  ) {
    throw new CompressionConfigError(
      `${where}: compressSetCookieResponses must be a boolean`,
    );
  }
  return {
    minBytes,
    level,
    contentTypes,
    compressSetCookieResponses: merged.compressSetCookieResponses ?? false,
  };
}

/**
 * Parse `Accept-Encoding` into coding -> q-value (lowercase tokens,
 * first occurrence wins). Malformed entries are dropped: a token
 * that is not a valid HTTP token, a q that is not a number in
 * [0, 1] with at most three decimals, or an unknown parameter.
 * Returns `undefined` when the header is absent.
 */
export function parseAcceptEncoding(
  headerValue: string | undefined,
): Map<string, number> | undefined {
  if (headerValue === undefined) return undefined;
  const out = new Map<string, number>();
  for (const entry of headerValue.split(",")) {
    const parts = entry.split(";").map((p) => p.trim());
    const token = (parts[0] ?? "").toLowerCase();
    if (!/^(?:\*|[!#$%&'*+\-.^_`|~0-9a-z]+)$/.test(token)) continue;
    let q = 1;
    let valid = true;
    for (const param of parts.slice(1)) {
      const match = /^q\s*=\s*(0(?:\.\d{1,3})?|1(?:\.0{1,3})?)$/i.exec(param);
      if (match === null) {
        valid = false;
        break;
      }
      q = Number(match[1]);
    }
    if (!valid) continue;
    if (!out.has(token)) out.set(token, q);
  }
  return out;
}

export type NegotiatedEncoding = "gzip" | "identity" | "not-acceptable";

export interface EncodingNegotiation {
  encoding: NegotiatedEncoding;
  /** Effective q-value for gzip (explicit, alias, or wildcard). */
  gzipQ: number;
  /** Effective q-value for identity (1 unless refused). */
  identityQ: number;
}

/**
 * Judge `Accept-Encoding` for a gateway that can produce exactly
 * two codings: gzip and identity. See the module doc for the rules.
 */
export function negotiateEncoding(
  headerValue: string | undefined,
): EncodingNegotiation {
  const parsed = parseAcceptEncoding(headerValue);
  if (parsed === undefined) return { encoding: "identity", gzipQ: 0, identityQ: 1 };
  if (parsed.size === 0) {
    // Present but empty (or all malformed): only identity is on
    // offer. A header of pure garbage is treated as empty rather
    // than as a refusal — the client named no coding it accepts.
    return { encoding: "identity", gzipQ: 0, identityQ: 1 };
  }
  const wildcardQ = parsed.get("*");
  // Explicit `gzip` beats its `x-gzip` alias, which beats `*`.
  const effectiveGzipQ =
    parsed.get("gzip") ?? parsed.get("x-gzip") ?? wildcardQ ?? 0;
  const identityQ = parsed.get("identity") ?? (wildcardQ === 0 ? 0 : 1);
  if (effectiveGzipQ > 0 && effectiveGzipQ >= identityQ) {
    return { encoding: "gzip", gzipQ: effectiveGzipQ, identityQ };
  }
  if (identityQ > 0) {
    return { encoding: "identity", gzipQ: effectiveGzipQ, identityQ };
  }
  return { encoding: "not-acceptable", gzipQ: effectiveGzipQ, identityQ };
}

/** Why a response was not transformed, counted by name in stats. */
export type CompressionSkipReason =
  | "no-body-status"
  | "head"
  | "already-encoded"
  | "no-transform"
  | "partial-content"
  | "set-cookie"
  | "content-type"
  | "too-small";

function headerValue(
  headers: Record<string, string>,
  name: string,
): string | undefined {
  for (const [key, value] of Object.entries(headers)) {
    if (key.toLowerCase() === name) return value;
  }
  return undefined;
}

/** Whether a response `Content-Type` matches the policy allowlist. */
export function isCompressibleContentType(
  policy: ResolvedCompressionPolicy,
  contentType: string | undefined,
): boolean {
  if (contentType === undefined) return false;
  const mediaType = contentType.split(";")[0]!.trim().toLowerCase();
  if (!/^[a-z0-9][a-z0-9!#$&^_.+-]*\/[a-z0-9][a-z0-9!#$&^_.+-]*$/.test(mediaType)) {
    return false;
  }
  const subtype = mediaType.split("/")[1]!;
  for (const pattern of policy.contentTypes) {
    if (pattern.startsWith("*+")) {
      if (subtype.endsWith(pattern.slice(1))) return true;
    } else if (pattern.endsWith("/*")) {
      if (mediaType.startsWith(pattern.slice(0, -1))) return true;
    } else if (pattern === mediaType) {
      return true;
    }
  }
  return false;
}

/**
 * Why this response must stay identity, or `undefined` when it may
 * be gzipped. When the client refused identity
 * (`identityRefused`), the two optimization skips (`too-small`,
 * `content-type`) yield; the hard exclusions do not.
 */
export function compressionSkipReason(
  policy: ResolvedCompressionPolicy,
  method: string,
  status: number,
  responseHeaders: Record<string, string>,
  bodyByteLength: number,
  identityRefused: boolean,
): CompressionSkipReason | undefined {
  if ((status >= 100 && status < 200) || status === 204 || status === 304) {
    return "no-body-status";
  }
  if (method.toUpperCase() === "HEAD") return "head";
  const contentEncoding = headerValue(responseHeaders, "content-encoding");
  if (
    contentEncoding !== undefined &&
    contentEncoding.trim().toLowerCase() !== "identity"
  ) {
    return "already-encoded";
  }
  const directives = (headerValue(responseHeaders, "cache-control") ?? "")
    .split(",")
    .map((d) => d.trim().toLowerCase().split("=")[0] ?? "");
  if (directives.includes("no-transform")) return "no-transform";
  if (status === 206 || headerValue(responseHeaders, "content-range") !== undefined) {
    return "partial-content";
  }
  if (
    !policy.compressSetCookieResponses &&
    headerValue(responseHeaders, "set-cookie") !== undefined
  ) {
    return "set-cookie";
  }
  if (!identityRefused) {
    if (!isCompressibleContentType(policy, headerValue(responseHeaders, "content-type"))) {
      return "content-type";
    }
    if (bodyByteLength < policy.minBytes) return "too-small";
  }
  return undefined;
}

/**
 * Weaken an `ETag` for a transformed representation: `"x"` becomes
 * `W/"x"`, an already-weak tag is kept, and a malformed tag is
 * dropped (`undefined`) rather than forwarded as a false validator.
 */
export function weakenEtag(etag: string): string | undefined {
  const trimmed = etag.trim();
  if (/^W\/".*"$/.test(trimmed)) return trimmed;
  if (/^".*"$/.test(trimmed)) return `W/${trimmed}`;
  return undefined;
}

/**
 * Merge `Accept-Encoding` into a response's `Vary` header (identity
 * and skipped responses on compression routes carry it too, so
 * shared caches partition by the negotiated coding). `Vary: *`
 * already covers everything and is kept verbatim. Input headers
 * are not mutated.
 */
export function withAcceptEncodingVary(
  headers: Record<string, string>,
): Record<string, string> {
  const out: Record<string, string> = {};
  const varyTokens: string[] = [];
  for (const [name, value] of Object.entries(headers)) {
    if (name.toLowerCase() === "vary") {
      for (const token of value.split(",")) {
        const trimmed = token.trim();
        if (
          trimmed.length > 0 &&
          !varyTokens.some((t) => t.toLowerCase() === trimmed.toLowerCase())
        ) {
          varyTokens.push(trimmed);
        }
      }
      continue;
    }
    out[name] = value;
  }
  if (!varyTokens.some((t) => t === "*" || t.toLowerCase() === "accept-encoding")) {
    varyTokens.push("Accept-Encoding");
  }
  out["vary"] = varyTokens.join(", ");
  return out;
}

const STALE_AFTER_TRANSFORM = new Set([
  "content-length",
  "content-encoding",
  "content-md5",
  "digest",
  "content-digest",
  "repr-digest",
  "accept-ranges",
  "etag",
  "vary",
]);

/**
 * Gzip a response body and rewrite its headers for the transformed
 * representation. Input headers are not mutated; header names the
 * gateway owns are emitted lowercase, others pass through as sent.
 */
export async function gzipResponse(
  policy: ResolvedCompressionPolicy,
  headers: Record<string, string>,
  body: string,
): Promise<{ headers: Record<string, string>; body: Buffer }> {
  const compressed = await gzipAsync(Buffer.from(body, "utf8"), {
    level: policy.level,
  });
  const out: Record<string, string> = {};
  const varyTokens: string[] = [];
  let etag: string | undefined;
  for (const [name, value] of Object.entries(headers)) {
    const lower = name.toLowerCase();
    if (lower === "vary") {
      for (const token of value.split(",")) {
        const trimmed = token.trim();
        if (
          trimmed.length > 0 &&
          !varyTokens.some((t) => t.toLowerCase() === trimmed.toLowerCase())
        ) {
          varyTokens.push(trimmed);
        }
      }
      continue;
    }
    if (lower === "etag") {
      etag = weakenEtag(value);
      continue;
    }
    if (STALE_AFTER_TRANSFORM.has(lower)) continue;
    out[name] = value;
  }
  if (!varyTokens.some((t) => t === "*" || t.toLowerCase() === "accept-encoding")) {
    varyTokens.push("Accept-Encoding");
  }
  out["vary"] = varyTokens.join(", ");
  if (etag !== undefined) out["etag"] = etag;
  out["content-encoding"] = "gzip";
  out["content-length"] = String(compressed.length);
  return { headers: out, body: compressed };
}

/** Per-route compression counters, as exposed to operators. */
export interface CompressionRouteStats {
  route: string;
  minBytes: number;
  level: number;
  contentTypes: string[];
  compressSetCookieResponses: boolean;
  /** Responses gzipped by the gateway. */
  compressed: number;
  /** Responses sent identity because negotiation chose identity. */
  identity: number;
  /** 406 answers: neither gzip nor identity was acceptable/possible. */
  notAcceptable: number;
  /** Identity-body bytes of compressed responses, before gzip. */
  bytesIn: number;
  /** Wire bytes of compressed responses, after gzip. */
  bytesOut: number;
  /** Named reasons responses that wanted gzip stayed identity. */
  skips: Record<CompressionSkipReason, number>;
}

export function emptyCompressionSkips(): Record<CompressionSkipReason, number> {
  return {
    "no-body-status": 0,
    head: 0,
    "already-encoded": 0,
    "no-transform": 0,
    "partial-content": 0,
    "set-cookie": 0,
    "content-type": 0,
    "too-small": 0,
  };
}
