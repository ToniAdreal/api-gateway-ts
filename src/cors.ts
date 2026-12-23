/**
 * CORS policy for browser callers, declared per route and resolved
 * once at construction.
 *
 *   cors: {
 *     allowedOrigins: ["https://app.example.com", "https://*.example.org"],
 *     allowedMethods: ["GET", "POST"],
 *     allowedHeaders: ["content-type", "x-api-key"],
 *     exposedHeaders: ["x-request-id"],
 *     allowCredentials: true,
 *     maxAgeSeconds: 600,
 *   }
 *
 * Semantics follow the Fetch standard's CORS protocol:
 *
 * - A preflight (`OPTIONS` + `Origin` +
 *   `Access-Control-Request-Method`) is answered by the gateway
 *   itself — browsers send it without credentials, so it must not
 *   need an API key, and it never reaches the upstream, the quota,
 *   or the token bucket. A preflight whose origin, requested
 *   method, or requested headers fall outside the policy is
 *   rejected with a named `403 CORS_*` error instead of a silent
 *   header omission, so misconfiguration is debuggable with curl.
 * - An actual request carrying an allowed `Origin` gets
 *   `Access-Control-Allow-Origin` (the origin reflected, or `*`
 *   for a wildcard policy without credentials), `Vary: Origin`,
 *   and — when configured — `Access-Control-Allow-Credentials`
 *   and `Access-Control-Expose-Headers`. This rides gateway
 *   rejections too, so browser code can read the error body.
 * - An actual request from a disallowed origin is still processed
 *   (CORS is not authentication: non-browser clients ignore it,
 *   and the API key / JWT gates still apply), but no
 *   `Access-Control-Allow-Origin` is emitted, so a browser will
 *   refuse to expose the response to the calling page.
 *
 * Origin patterns are exact origins (`https://app.example.com`,
 * port included when non-default), single-label subdomain
 * wildcards (`https://*.example.com` matches
 * `https://app.example.com` but not `https://example.com`,
 * `https://a.b.example.com`, or `https://evilexample.com`), or
 * the bare `*`. Dangerous combinations fail closed at
 * construction: `allowCredentials` with `*` (browsers reject it
 * and reflecting any origin with credentials would defeat the
 * allowlist), origins carrying a path/query/fragment, unknown
 * keys, and wildcard header names.
 *
 * Honest boundary: CORS is a browser-enforced read barrier, not
 * server-side authorization. It decides which web pages may read
 * responses; it does not stop curl, a server-side caller, or a
 * page from sending requests. Authentication and route
 * permission remain the gateway's actual access control.
 */

export interface CorsConfig {
  /**
   * Origins allowed to read responses: exact origins
   * (`"https://app.example.com"`), single-label subdomain
   * wildcards (`"https://*.example.com"`), or `"*"` (any origin;
   * incompatible with `allowCredentials`). Non-empty.
   */
  allowedOrigins: string[];
  /**
   * Methods a preflight may ask for. Defaults to the route's
   * `methods` allowlist when one is declared, otherwise
   * GET/HEAD/POST/PUT/PATCH/DELETE. Must be a subset of the
   * route's `methods` when both are declared.
   */
  allowedMethods?: string[];
  /**
   * Request headers a preflight may ask for (case-insensitive).
   * Defaults to the headers this gateway itself reads:
   * content-type, x-api-key, authorization, idempotency-key.
   * CORS-safelisted headers (accept, accept-language,
   * content-language, and a safelisted content-type) never need
   * listing.
   */
  allowedHeaders?: string[];
  /**
   * Response headers browser code may read beyond the safelisted
   * set. Defaults to the gateway's own decision headers:
   * x-gateway-route, x-ratelimit-limit, x-ratelimit-remaining,
   * retry-after, idempotent-replay.
   */
  exposedHeaders?: string[];
  /**
   * Emit `Access-Control-Allow-Credentials: true` for allowed
   * origins. Rejected in combination with a `*` origin.
   */
  allowCredentials?: boolean;
  /** Preflight cache lifetime in seconds (0-86400, default 600). */
  maxAgeSeconds?: number;
}

/** One validated origin pattern. */
export interface CorsOriginPattern {
  kind: "any" | "exact" | "subdomain";
  /** Lowercase scheme; absent for `kind: "any"`. */
  scheme?: string;
  /** Lowercase host (the parent domain for `kind: "subdomain"`). */
  host?: string;
  /** Effective port (explicit, or the scheme default). */
  port?: number;
}

/** A validated CORS policy with defaults applied. */
export interface ResolvedCorsPolicy {
  origins: CorsOriginPattern[];
  /** As declared, for operator display. */
  allowedOrigins: string[];
  allowedMethods: string[];
  allowedHeaders: string[];
  exposedHeaders: string[];
  allowCredentials: boolean;
  maxAgeSeconds: number;
}

export class CorsConfigError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "CorsConfigError";
  }
}

export const DEFAULT_CORS_ALLOWED_HEADERS: readonly string[] = [
  "content-type",
  "x-api-key",
  "authorization",
  "idempotency-key",
];

export const DEFAULT_CORS_EXPOSED_HEADERS: readonly string[] = [
  "x-gateway-route",
  "x-ratelimit-limit",
  "x-ratelimit-remaining",
  "retry-after",
  "idempotent-replay",
];

const DEFAULT_CORS_METHODS: readonly string[] = [
  "GET",
  "HEAD",
  "POST",
  "PUT",
  "PATCH",
  "DELETE",
];

/** Headers a browser never preflights; always allowed when asked. */
const SAFELISTED_REQUEST_HEADERS: ReadonlySet<string> = new Set([
  "accept",
  "accept-language",
  "content-language",
  "content-type",
]);

const KNOWN_KEYS: ReadonlySet<string> = new Set([
  "allowedOrigins",
  "allowedMethods",
  "allowedHeaders",
  "exposedHeaders",
  "allowCredentials",
  "maxAgeSeconds",
]);

const HEADER_NAME = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/;
const METHOD_NAME = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/;

function defaultPort(scheme: string): number {
  return scheme === "https" ? 443 : 80;
}

/**
 * Parse one declared origin pattern. Fails closed on anything
 * that is not `*`, an exact http(s) origin, or a single-label
 * subdomain wildcard: a path, query, fragment, userinfo, trailing
 * slash, or non-http(s) scheme in an allowlist entry is an
 * operator mistake that would otherwise silently never match.
 */
function parseOriginPattern(value: unknown, where: string): CorsOriginPattern {
  if (typeof value !== "string" || value.length === 0) {
    throw new CorsConfigError(`${where}: allowedOrigins entries must be non-empty strings`);
  }
  if (value === "*") return { kind: "any" };
  const match =
    /^(https?):\/\/(\*\.)?(\[[0-9A-Fa-f:]+\]|[A-Za-z0-9.-]+)(?::([0-9]{1,5}))?$/.exec(
      value,
    );
  if (match === null) {
    throw new CorsConfigError(
      `${where}: allowedOrigins entry must be "*", an exact origin like "https://app.example.com", or a subdomain wildcard like "https://*.example.com" (no path, query, or trailing slash): ${value}`,
    );
  }
  const scheme = match[1]!.toLowerCase();
  const host = match[3]!.toLowerCase();
  if (
    host.startsWith(".") ||
    host.endsWith(".") ||
    host.includes("..") ||
    // A subdomain wildcard's parent must be a real domain; an exact
    // origin may be a single-label dev host (localhost) or an IP.
    (match[2] !== undefined && !host.includes(".")) ||
    (match[2] !== undefined && host.startsWith("["))
  ) {
    throw new CorsConfigError(`${where}: allowedOrigins entry has a malformed host: ${value}`);
  }
  const port = match[4] === undefined ? defaultPort(scheme) : Number(match[4]);
  if (port < 1 || port > 65535) {
    throw new CorsConfigError(`${where}: allowedOrigins entry has an invalid port: ${value}`);
  }
  return {
    kind: match[2] === undefined ? "exact" : "subdomain",
    scheme,
    host,
    port,
  };
}

function resolveNameList(
  value: string[] | undefined,
  fallback: readonly string[],
  where: string,
  field: string,
  pattern: RegExp,
  normalize: (name: string) => string,
): string[] {
  if (value === undefined) return [...fallback];
  if (!Array.isArray(value) || value.length === 0) {
    throw new CorsConfigError(`${where}: ${field} must be a non-empty array when set`);
  }
  const out: string[] = [];
  for (const entry of value) {
    if (typeof entry !== "string" || !pattern.test(entry)) {
      throw new CorsConfigError(
        `${where}: ${field} entries must be valid names (no wildcards): ${String(entry)}`,
      );
    }
    const normalized = normalize(entry);
    if (!out.includes(normalized)) out.push(normalized);
  }
  return out;
}

/**
 * Validate a route's CORS declaration and apply defaults.
 * `routeMethods` is the route's method allowlist when declared:
 * it becomes the default `allowedMethods`, and an explicit
 * `allowedMethods` reaching beyond it is a construction error
 * (a preflight must not advertise a method the gateway then
 * rejects `405`).
 */
export function resolveCorsPolicy(
  cfg: CorsConfig,
  where = "cors",
  routeMethods?: string[],
): ResolvedCorsPolicy {
  if (typeof cfg !== "object" || cfg === null || Array.isArray(cfg)) {
    throw new CorsConfigError(`${where}: must be an object`);
  }
  for (const key of Object.keys(cfg)) {
    if (!KNOWN_KEYS.has(key)) {
      throw new CorsConfigError(
        `${where}: unknown key "${key}" (known: allowedOrigins, allowedMethods, allowedHeaders, exposedHeaders, allowCredentials, maxAgeSeconds)`,
      );
    }
  }
  if (!Array.isArray(cfg.allowedOrigins) || cfg.allowedOrigins.length === 0) {
    throw new CorsConfigError(`${where}: allowedOrigins must be a non-empty array`);
  }
  const origins: CorsOriginPattern[] = [];
  const declared: string[] = [];
  for (const entry of cfg.allowedOrigins) {
    const pattern = parseOriginPattern(entry, where);
    const key = JSON.stringify(pattern);
    if (!origins.some((o) => JSON.stringify(o) === key)) {
      origins.push(pattern);
      declared.push(entry as string);
    }
  }
  const allowCredentials = cfg.allowCredentials ?? false;
  if (typeof allowCredentials !== "boolean") {
    throw new CorsConfigError(`${where}: allowCredentials must be a boolean`);
  }
  if (allowCredentials && origins.some((o) => o.kind === "any")) {
    throw new CorsConfigError(
      `${where}: allowCredentials cannot be combined with a "*" origin; list the exact origins that may send credentials`,
    );
  }
  const routeMethodSet =
    routeMethods === undefined
      ? undefined
      : routeMethods.map((m) => m.toUpperCase());
  const allowedMethods = resolveNameList(
    cfg.allowedMethods,
    routeMethodSet ?? DEFAULT_CORS_METHODS,
    where,
    "allowedMethods",
    METHOD_NAME,
    (m) => m.toUpperCase(),
  );
  if (routeMethodSet !== undefined) {
    const beyond = allowedMethods.filter((m) => !routeMethodSet.includes(m));
    if (beyond.length > 0) {
      throw new CorsConfigError(
        `${where}: allowedMethods ${beyond.join(", ")} exceed the route's methods allowlist (${routeMethodSet.join(", ")}); a preflight must not advertise a method the gateway rejects`,
      );
    }
  }
  const allowedHeaders = resolveNameList(
    cfg.allowedHeaders,
    DEFAULT_CORS_ALLOWED_HEADERS,
    where,
    "allowedHeaders",
    HEADER_NAME,
    (h) => h.toLowerCase(),
  );
  const exposedHeaders = resolveNameList(
    cfg.exposedHeaders,
    DEFAULT_CORS_EXPOSED_HEADERS,
    where,
    "exposedHeaders",
    HEADER_NAME,
    (h) => h.toLowerCase(),
  );
  const maxAgeSeconds = cfg.maxAgeSeconds ?? 600;
  if (
    !Number.isInteger(maxAgeSeconds) ||
    maxAgeSeconds < 0 ||
    maxAgeSeconds > 86_400
  ) {
    throw new CorsConfigError(
      `${where}: maxAgeSeconds must be an integer between 0 and 86400`,
    );
  }
  return {
    origins,
    allowedOrigins: declared,
    allowedMethods,
    allowedHeaders,
    exposedHeaders,
    allowCredentials,
    maxAgeSeconds,
  };
}

interface ParsedOrigin {
  scheme: string;
  host: string;
  port: number;
  /** Normalized serialization: scheme://host[:non-default-port]. */
  serialized: string;
}

/**
 * Parse a request `Origin` header value. Returns undefined for
 * anything that is not exactly one serialized http(s) origin —
 * including the opaque-origin literal `null`, comma-joined
 * multi-origin values, and values carrying a path. Such origins
 * never match a policy.
 */
function parseRequestOrigin(value: string): ParsedOrigin | undefined {
  const match =
    /^(https?):\/\/(\[[0-9A-Fa-f:]+\]|[A-Za-z0-9.-]+)(?::([0-9]{1,5}))?$/.exec(
      value.trim(),
    );
  if (match === null) return undefined;
  const scheme = match[1]!.toLowerCase();
  const host = match[2]!.toLowerCase();
  if (host.startsWith(".") || host.endsWith(".") || host.includes("..")) {
    return undefined;
  }
  const port = match[3] === undefined ? defaultPort(scheme) : Number(match[3]);
  if (port < 1 || port > 65535) return undefined;
  return {
    scheme,
    host,
    port,
    serialized:
      port === defaultPort(scheme)
        ? `${scheme}://${host}`
        : `${scheme}://${host}:${port}`,
  };
}

/**
 * The `Access-Control-Allow-Origin` value for a request origin,
 * or undefined when the origin is not allowed. A wildcard policy
 * answers `*`; exact and subdomain matches reflect the
 * normalized request origin (never the pattern), which is what
 * credentialed browser requests require.
 */
export function matchCorsOrigin(
  policy: ResolvedCorsPolicy,
  origin: string | undefined,
): string | undefined {
  if (origin === undefined) return undefined;
  const parsed = parseRequestOrigin(origin);
  if (parsed === undefined) return undefined;
  for (const pattern of policy.origins) {
    if (pattern.kind === "any") return "*";
    if (pattern.scheme !== parsed.scheme || pattern.port !== parsed.port) {
      continue;
    }
    if (pattern.kind === "exact" && pattern.host === parsed.host) {
      return parsed.serialized;
    }
    if (pattern.kind === "subdomain" && pattern.host !== undefined) {
      const suffix = `.${pattern.host}`;
      if (parsed.host.endsWith(suffix)) {
        const label = parsed.host.slice(0, -suffix.length);
        // Exactly one label: app.example.com matches *.example.com,
        // a.b.example.com does not.
        if (label.length > 0 && !label.includes(".")) {
          return parsed.serialized;
        }
      }
    }
  }
  return undefined;
}

/** CORS response headers for an actual (non-preflight) request. */
export function corsActualHeaders(
  policy: ResolvedCorsPolicy,
  origin: string | undefined,
): Record<string, string> {
  const headers: Record<string, string> = { vary: "Origin" };
  const allowOrigin = matchCorsOrigin(policy, origin);
  if (allowOrigin === undefined) return headers;
  headers["access-control-allow-origin"] = allowOrigin;
  if (policy.allowCredentials) {
    headers["access-control-allow-credentials"] = "true";
  }
  if (policy.exposedHeaders.length > 0) {
    headers["access-control-expose-headers"] = policy.exposedHeaders.join(", ");
  }
  return headers;
}

export type CorsPreflightVerdict =
  | { ok: true; headers: Record<string, string> }
  | { ok: false; code: string; message: string };

/**
 * Judge a preflight: origin against the allowlist, the
 * `Access-Control-Request-Method` against `allowedMethods`, and
 * every `Access-Control-Request-Headers` entry against
 * `allowedHeaders` (safelisted headers always pass). On success
 * the full preflight header set is returned; on failure a named
 * error code distinguishes which leg of the policy refused.
 */
export function judgeCorsPreflight(
  policy: ResolvedCorsPolicy,
  origin: string | undefined,
  requestMethod: string | undefined,
  requestHeaders: string | undefined,
): CorsPreflightVerdict {
  const allowOrigin = matchCorsOrigin(policy, origin);
  if (allowOrigin === undefined) {
    return {
      ok: false,
      code: "CORS_ORIGIN_NOT_ALLOWED",
      message: `origin ${origin ?? "(missing)"} is not in this route's CORS allowlist`,
    };
  }
  const method = (requestMethod ?? "").trim().toUpperCase();
  if (!policy.allowedMethods.includes(method)) {
    return {
      ok: false,
      code: "CORS_METHOD_NOT_ALLOWED",
      message: `method ${method || "(missing)"} is not allowed by this route's CORS policy (allowed: ${policy.allowedMethods.join(", ")})`,
    };
  }
  const asked =
    requestHeaders === undefined
      ? []
      : requestHeaders
          .split(",")
          .map((h) => h.trim().toLowerCase())
          .filter((h) => h.length > 0);
  const refused = asked.filter(
    (h) =>
      !SAFELISTED_REQUEST_HEADERS.has(h) && !policy.allowedHeaders.includes(h),
  );
  if (refused.length > 0) {
    return {
      ok: false,
      code: "CORS_HEADERS_NOT_ALLOWED",
      message: `request header(s) ${refused.join(", ")} are not allowed by this route's CORS policy (allowed: ${policy.allowedHeaders.join(", ")})`,
    };
  }
  const headers: Record<string, string> = {
    "access-control-allow-origin": allowOrigin,
    "access-control-allow-methods": policy.allowedMethods.join(", "),
    vary: "Origin, Access-Control-Request-Method, Access-Control-Request-Headers",
  };
  if (policy.allowedHeaders.length > 0) {
    headers["access-control-allow-headers"] = policy.allowedHeaders.join(", ");
  }
  if (policy.allowCredentials) {
    headers["access-control-allow-credentials"] = "true";
  }
  headers["access-control-max-age"] = String(policy.maxAgeSeconds);
  return { ok: true, headers };
}

/** Per-route CORS counters, as exposed to operators. */
export interface CorsRouteStats {
  route: string;
  allowedOrigins: string[];
  allowCredentials: boolean;
  /** Preflights answered `204` by the gateway. */
  preflights: number;
  /** Preflights rejected with a named `403 CORS_*` error. */
  preflightRejections: number;
  /** Actual requests carrying an allowed `Origin`. */
  originAllowed: number;
  /** Actual requests carrying a disallowed `Origin` (processed, no ACAO). */
  originRejected: number;
}
