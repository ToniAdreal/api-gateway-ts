/**
 * API version lifecycle governance: per-route deprecation and sunset
 * declarations, resolved once at construction and judged against the
 * gateway's injectable clock on every request.
 *
 * A route may declare which API version it serves and when that
 * version stops being current:
 *
 *   version: {
 *     version: "v1",
 *     deprecatedAt: "2026-06-01T00:00:00Z",
 *     sunsetAt: "2027-01-01T00:00:00Z",
 *     successor: "/api/v2",
 *   }
 *
 * Three states follow from the clock:
 *
 * - `current`    — before `deprecatedAt` (or no lifecycle declared):
 *                  requests proxy with no lifecycle headers.
 * - `deprecated` — at/after `deprecatedAt`, before `sunsetAt`:
 *                  requests still proxy, but every response from the
 *                  version gate onward carries the RFC 9745
 *                  `Deprecation` header (the deprecation instant as
 *                  an SF date, `@<unix-seconds>`), the RFC 8594
 *                  `Sunset` header (the removal instant as an
 *                  HTTP-date) when a sunset is scheduled, and a
 *                  `Link: <successor>; rel="successor-version"`
 *                  header when a successor path is declared. Each
 *                  authorized call is counted per principal
 *                  (`deprecatedCalls`) so operators can see who is
 *                  still on the old version before it disappears.
 * - `sunset`     — at/after `sunsetAt`: the version is gone. Requests
 *                  are rejected `410 VERSION_SUNSET` naming the
 *                  successor, before idempotency replay, schema
 *                  validation, quota, breaker, and rate limiting —
 *                  a removed version consumes nothing and never
 *                  reaches the upstream. The exact sunset instant
 *                  already rejects (the boundary belongs to sunset).
 *
 * Honest boundary: this is the gateway surface only — headers,
 * counting, and the post-sunset rejection. Whether clients actually
 * migrate before the sunset is still the caller's job; the gateway
 * makes the deadline machine-readable and the remaining traffic
 * visible, it cannot move anyone.
 */

export interface RouteVersionConfig {
  /** Version label this route serves, e.g. "v1". Non-empty. */
  version: string;
  /**
   * When the version became (or becomes) deprecated: an ISO 8601
   * string or epoch milliseconds. At/after this instant responses
   * carry the lifecycle headers and calls count as deprecated.
   */
  deprecatedAt?: string | number;
  /**
   * When the version is removed: an ISO 8601 string or epoch
   * milliseconds. At/after this instant requests are rejected
   * `410 VERSION_SUNSET`. Must not precede `deprecatedAt`.
   */
  sunsetAt?: string | number;
  /**
   * Where callers should migrate: a path on this gateway ("/api/v2")
   * or an absolute https URL. Emitted as
   * `Link: <successor>; rel="successor-version"` and named in the
   * sunset rejection body.
   */
  successor?: string;
}

/** A validated lifecycle declaration with instants in epoch ms. */
export interface ResolvedRouteVersion {
  version: string;
  deprecatedAtMs?: number;
  sunsetAtMs?: number;
  successor?: string;
}

export type RouteVersionState = "current" | "deprecated" | "sunset";

export class DeprecationConfigError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "DeprecationConfigError";
  }
}

const KNOWN_KEYS: ReadonlySet<string> = new Set([
  "version",
  "deprecatedAt",
  "sunsetAt",
  "successor",
]);

function parseInstant(value: unknown, where: string, field: string): number {
  if (typeof value === "number") {
    if (!Number.isFinite(value) || value < 0) {
      throw new DeprecationConfigError(
        `${where}: ${field} must be a finite epoch-ms number >= 0 or an ISO 8601 string`,
      );
    }
    return value;
  }
  if (typeof value === "string" && value.length > 0) {
    const ms = Date.parse(value);
    if (!Number.isNaN(ms)) return ms;
  }
  throw new DeprecationConfigError(
    `${where}: ${field} must be an ISO 8601 date string or epoch milliseconds: ${String(value)}`,
  );
}

/**
 * Validate a route's lifecycle declaration. Fails closed on unknown
 * keys (a misspelled `sunset` must not silently mean "never removed"),
 * an empty version label, unparseable instants, a sunset before the
 * deprecation, a successor that is neither a gateway path nor an
 * https URL, and a declaration with neither instant (dead config the
 * operator probably believes is signalling something).
 */
export function resolveRouteVersion(
  cfg: RouteVersionConfig,
  where = "version",
): ResolvedRouteVersion {
  if (typeof cfg !== "object" || cfg === null || Array.isArray(cfg)) {
    throw new DeprecationConfigError(`${where}: must be an object`);
  }
  for (const key of Object.keys(cfg)) {
    if (!KNOWN_KEYS.has(key)) {
      throw new DeprecationConfigError(
        `${where}: unknown key "${key}" (known: version, deprecatedAt, sunsetAt, successor)`,
      );
    }
  }
  if (typeof cfg.version !== "string" || cfg.version.length === 0) {
    throw new DeprecationConfigError(`${where}: version must be a non-empty string`);
  }
  if (cfg.deprecatedAt === undefined && cfg.sunsetAt === undefined) {
    throw new DeprecationConfigError(
      `${where}: declare deprecatedAt and/or sunsetAt; a version label alone signals nothing`,
    );
  }
  const deprecatedAtMs =
    cfg.deprecatedAt === undefined
      ? undefined
      : parseInstant(cfg.deprecatedAt, where, "deprecatedAt");
  const sunsetAtMs =
    cfg.sunsetAt === undefined
      ? undefined
      : parseInstant(cfg.sunsetAt, where, "sunsetAt");
  if (
    deprecatedAtMs !== undefined &&
    sunsetAtMs !== undefined &&
    sunsetAtMs < deprecatedAtMs
  ) {
    throw new DeprecationConfigError(
      `${where}: sunsetAt (${new Date(sunsetAtMs).toISOString()}) precedes deprecatedAt (${new Date(deprecatedAtMs).toISOString()})`,
    );
  }
  if (cfg.successor !== undefined) {
    if (
      typeof cfg.successor !== "string" ||
      !(cfg.successor.startsWith("/") || cfg.successor.startsWith("https://"))
    ) {
      throw new DeprecationConfigError(
        `${where}: successor must be a gateway path starting with "/" or an https URL: ${String(cfg.successor)}`,
      );
    }
  }
  return {
    version: cfg.version,
    ...(deprecatedAtMs !== undefined ? { deprecatedAtMs } : {}),
    ...(sunsetAtMs !== undefined ? { sunsetAtMs } : {}),
    ...(cfg.successor !== undefined ? { successor: cfg.successor } : {}),
  };
}

/**
 * The lifecycle state at `nowMs`. The sunset instant itself is
 * already `sunset` and the deprecation instant itself is already
 * `deprecated` — both boundaries belong to the later state. A route
 * with only `sunsetAt` is `current` (and sends no warning headers)
 * until the removal instant, then `sunset`; declare `deprecatedAt`
 * as well to get the announcement window.
 */
export function routeVersionState(
  resolved: ResolvedRouteVersion,
  nowMs: number,
): RouteVersionState {
  if (resolved.sunsetAtMs !== undefined && nowMs >= resolved.sunsetAtMs) {
    return "sunset";
  }
  if (resolved.deprecatedAtMs !== undefined && nowMs >= resolved.deprecatedAtMs) {
    return "deprecated";
  }
  return "current";
}

/**
 * The lifecycle response headers for a deprecated (or sunset) route:
 * RFC 9745 `Deprecation` as an SF date (`@<unix-seconds>` of the
 * deprecation instant; the sunset instant when only a sunset is
 * declared), RFC 8594 `Sunset` as an IMF-fixdate HTTP-date, and the
 * successor `Link`. Fields the declaration omits are omitted here.
 */
export function deprecationHeaders(
  resolved: ResolvedRouteVersion,
): Record<string, string> {
  const headers: Record<string, string> = {};
  const deprecationMs = resolved.deprecatedAtMs ?? resolved.sunsetAtMs;
  if (deprecationMs !== undefined) {
    headers["deprecation"] = `@${Math.floor(deprecationMs / 1000)}`;
  }
  if (resolved.sunsetAtMs !== undefined) {
    headers["sunset"] = new Date(resolved.sunsetAtMs).toUTCString();
  }
  if (resolved.successor !== undefined) {
    headers["link"] = `<${resolved.successor}>; rel="successor-version"`;
  }
  return headers;
}

/** Operator view of one route's lifecycle, as exposed over admin. */
export interface RouteVersionSnapshot {
  route: string;
  version: string;
  state: RouteVersionState;
  /** ISO 8601, when declared. */
  deprecatedAt?: string;
  /** ISO 8601, when declared. */
  sunsetAt?: string;
  successor?: string;
}

export function routeVersionSnapshot(
  route: string,
  resolved: ResolvedRouteVersion,
  nowMs: number,
): RouteVersionSnapshot {
  return {
    route,
    version: resolved.version,
    state: routeVersionState(resolved, nowMs),
    ...(resolved.deprecatedAtMs !== undefined
      ? { deprecatedAt: new Date(resolved.deprecatedAtMs).toISOString() }
      : {}),
    ...(resolved.sunsetAtMs !== undefined
      ? { sunsetAt: new Date(resolved.sunsetAtMs).toISOString() }
      : {}),
    ...(resolved.successor !== undefined ? { successor: resolved.successor } : {}),
  };
}
