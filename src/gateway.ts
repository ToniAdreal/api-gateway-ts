import { createHash, randomBytes, timingSafeEqual } from "node:crypto";

/**
 * api-gateway-ts core.
 *
 * A route-table reverse-proxy core with four cross-cutting concerns, each
 * pinned by behavior tests:
 *
 * 1. API-key auth — keys are stored only as SHA-256 hashes, compared in
 *    constant time, and bound to the route prefixes they may call.
 * 2. Rate limiting — a token bucket per (key, route) pair with refill math
 *    driven by an injectable clock, so tests advance time instead of
 *    sleeping. Over-limit requests get 429 + `Retry-After`.
 * 3. Usage metering — per-key counters plus one JSONL log entry per gateway
 *    decision, queryable through the admin surface.
 * 4. Abuse detection — a burst-rate heuristic and an upstream-error-rate
 *    heuristic, either of which temporarily bans the key with a reason code.
 *    Bans expire on their own; attempts made while banned do not extend them.
 *
 * The gateway is transport-agnostic: `handle()` takes a plain request object
 * and returns a plain response object. `server.ts` adapts it to `node:http`.
 */

export interface GatewayRequest {
  method: string;
  /** Path, optionally with a query string (the query is ignored for routing). */
  path: string;
  headers?: Record<string, string | string[] | undefined>;
  body?: string;
}

export interface GatewayResponse {
  status: number;
  headers: Record<string, string>;
  body: string;
}

export interface UpstreamRequest {
  method: string;
  /** Full gateway path, query string stripped. */
  path: string;
  /** Path with the matched route prefix stripped ("/" when nothing remains). */
  upstreamPath: string;
  routePrefix: string;
  headers: Record<string, string>;
  body: string;
  keyId: string;
}

export interface UpstreamResponse {
  status: number;
  headers?: Record<string, string>;
  body?: string;
}

export type UpstreamHandler = (
  req: UpstreamRequest,
) => Promise<UpstreamResponse> | UpstreamResponse;

export interface RateLimitConfig {
  /** Bucket size: the maximum burst a key may spend at once on one route. */
  capacity: number;
  /** Tokens refilled per second. Fractional refill accrues continuously. */
  refillPerSecond: number;
}

export interface RouteConfig {
  /** Path prefix this route owns, e.g. "/api". Longest matching prefix wins. */
  prefix: string;
  /** Name of an entry in `upstreams`. */
  upstream: string;
  /** Optional method allowlist (case-insensitive). Omit to allow all. */
  methods?: string[];
  /** Optional per-route rate limit; falls back to the gateway default. */
  rateLimit?: RateLimitConfig;
}

export interface AbuseConfig {
  /** Sliding window both heuristics observe, in milliseconds. */
  windowMs: number;
  /**
   * Authorized attempts allowed per key inside the window. The next attempt
   * triggers a BURST ban and is itself rejected.
   */
  burstLimit: number;
  /** Upstream error ratio (0..1) at or above which a key is banned. */
  errorRateThreshold: number;
  /** Minimum proxied samples in the window before the error rate is judged. */
  errorMinSamples: number;
  /** How long a ban lasts, in milliseconds. Bans never extend. */
  banDurationMs: number;
}

export interface GatewayOptions {
  routes: RouteConfig[];
  upstreams: Record<string, UpstreamHandler>;
  /** Enables /admin/* when set. Compared hashed, in constant time. */
  adminKey?: string;
  /** Default bucket for routes without their own `rateLimit`. */
  rateLimit?: RateLimitConfig;
  abuse?: Partial<AbuseConfig>;
  /** Injectable clock (milliseconds). Defaults to Date.now. */
  now?: () => number;
  /** Called with every usage-log entry (e.g. to append JSONL to a file). */
  onUsage?: (entry: UsageLogEntry) => void;
}

export type BanReason = "BURST" | "UPSTREAM_ERROR_RATE";

export interface Ban {
  keyId: string;
  reason: BanReason;
  bannedAt: number;
  expiresAt: number;
  detail: string;
}

export interface KeyUsage {
  keyId: string;
  label: string;
  /** Every request attributed to this key (auth passed), whatever the outcome. */
  totalRequests: number;
  /** Requests forwarded to an upstream (including upstream 5xx and throws). */
  proxied: number;
  rateLimited: number;
  forbidden: number;
  bannedRejections: number;
  /** Proxied requests whose upstream answered >= 500 or threw. */
  upstreamErrors: number;
}

export interface UsageLogEntry {
  ts: number;
  keyId: string | null;
  method: string;
  path: string;
  route: string | null;
  status: number;
  outcome: string;
}

export interface CreatedKey {
  id: string;
  /** Plaintext key, returned exactly once. Only its hash is stored. */
  apiKey: string;
  label: string;
  allowedPrefixes: string[];
  createdAt: number;
}

export interface KeyInfo {
  id: string;
  label: string;
  allowedPrefixes: string[];
  createdAt: number;
  revoked: boolean;
}

export class GatewayConfigError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "GatewayConfigError";
  }
}

interface KeyRecord {
  id: string;
  label: string;
  keyHashHex: string;
  allowedPrefixes: string[];
  createdAt: number;
  revoked: boolean;
}

interface Bucket {
  tokens: number;
  lastRefillAt: number;
}

interface AbuseState {
  attempts: number[];
  outcomes: { ts: number; error: boolean }[];
}

const DEFAULT_RATE_LIMIT: RateLimitConfig = { capacity: 60, refillPerSecond: 10 };
const DEFAULT_ABUSE: AbuseConfig = {
  windowMs: 60_000,
  burstLimit: 120,
  errorRateThreshold: 0.5,
  errorMinSamples: 10,
  banDurationMs: 300_000,
};

function sha256Hex(value: string): string {
  return createHash("sha256").update(value, "utf8").digest("hex");
}

function hashEquals(storedHex: string, presented: string): boolean {
  const a = Buffer.from(storedHex, "hex");
  const b = Buffer.from(sha256Hex(presented), "hex");
  return a.length === b.length && timingSafeEqual(a, b);
}

function isPositiveFinite(n: unknown): n is number {
  return typeof n === "number" && Number.isFinite(n) && n > 0;
}

function validateRateLimit(cfg: RateLimitConfig, where: string): void {
  if (!isPositiveFinite(cfg.capacity)) {
    throw new GatewayConfigError(`${where}: capacity must be a positive finite number`);
  }
  if (!isPositiveFinite(cfg.refillPerSecond)) {
    throw new GatewayConfigError(
      `${where}: refillPerSecond must be a positive finite number`,
    );
  }
}

function validateAllowedPrefixes(prefixes: unknown): string[] {
  if (!Array.isArray(prefixes) || prefixes.length === 0) {
    throw new GatewayConfigError("allowedPrefixes must be a non-empty array");
  }
  for (const p of prefixes) {
    if (typeof p !== "string" || (p !== "*" && !p.startsWith("/"))) {
      throw new GatewayConfigError(
        `allowedPrefixes entries must be "*" or start with "/": ${String(p)}`,
      );
    }
  }
  return [...prefixes];
}

export class ApiGateway {
  private readonly routes: RouteConfig[];
  private readonly upstreams: Record<string, UpstreamHandler>;
  private readonly adminKeyHashHex: string | undefined;
  private readonly defaultRateLimit: RateLimitConfig;
  private readonly abuse: AbuseConfig;
  private readonly now: () => number;
  private readonly onUsage: ((entry: UsageLogEntry) => void) | undefined;

  private readonly keys = new Map<string, KeyRecord>();
  private readonly buckets = new Map<string, Bucket>();
  private readonly bans = new Map<string, Ban>();
  private readonly abuseStates = new Map<string, AbuseState>();
  private readonly usage = new Map<string, KeyUsage>();
  private readonly log: UsageLogEntry[] = [];

  constructor(options: GatewayOptions) {
    if (!Array.isArray(options.routes) || options.routes.length === 0) {
      throw new GatewayConfigError("routes must be a non-empty array");
    }
    const seenPrefixes = new Set<string>();
    for (const route of options.routes) {
      if (typeof route.prefix !== "string" || !route.prefix.startsWith("/")) {
        throw new GatewayConfigError(
          `route prefix must start with "/": ${String(route.prefix)}`,
        );
      }
      if (route.prefix.length > 1 && route.prefix.endsWith("/")) {
        throw new GatewayConfigError(
          `route prefix must not end with "/": ${route.prefix}`,
        );
      }
      if (seenPrefixes.has(route.prefix)) {
        throw new GatewayConfigError(`duplicate route prefix: ${route.prefix}`);
      }
      seenPrefixes.add(route.prefix);
      if (typeof options.upstreams[route.upstream] !== "function") {
        throw new GatewayConfigError(
          `route ${route.prefix} references unknown upstream: ${route.upstream}`,
        );
      }
      if (route.rateLimit !== undefined) {
        validateRateLimit(route.rateLimit, `route ${route.prefix} rateLimit`);
      }
    }
    this.routes = [...options.routes];
    this.upstreams = { ...options.upstreams };

    if (options.adminKey !== undefined) {
      if (typeof options.adminKey !== "string" || options.adminKey.length === 0) {
        throw new GatewayConfigError("adminKey must be a non-empty string when set");
      }
      this.adminKeyHashHex = sha256Hex(options.adminKey);
    }

    this.defaultRateLimit = options.rateLimit ?? DEFAULT_RATE_LIMIT;
    validateRateLimit(this.defaultRateLimit, "rateLimit");

    this.abuse = { ...DEFAULT_ABUSE, ...(options.abuse ?? {}) };
    if (!isPositiveFinite(this.abuse.windowMs)) {
      throw new GatewayConfigError("abuse.windowMs must be a positive finite number");
    }
    if (!Number.isInteger(this.abuse.burstLimit) || this.abuse.burstLimit < 1) {
      throw new GatewayConfigError("abuse.burstLimit must be an integer >= 1");
    }
    if (
      typeof this.abuse.errorRateThreshold !== "number" ||
      !(this.abuse.errorRateThreshold > 0 && this.abuse.errorRateThreshold <= 1)
    ) {
      throw new GatewayConfigError("abuse.errorRateThreshold must be in (0, 1]");
    }
    if (!Number.isInteger(this.abuse.errorMinSamples) || this.abuse.errorMinSamples < 1) {
      throw new GatewayConfigError("abuse.errorMinSamples must be an integer >= 1");
    }
    if (!isPositiveFinite(this.abuse.banDurationMs)) {
      throw new GatewayConfigError("abuse.banDurationMs must be a positive finite number");
    }

    this.now = options.now ?? Date.now;
    this.onUsage = options.onUsage;
  }

  // ---------------------------------------------------------------- keys

  /** Register a caller-supplied API key. Only its SHA-256 hash is stored. */
  addKey(input: {
    apiKey: string;
    allowedPrefixes: string[];
    label?: string;
    id?: string;
  }): CreatedKey {
    if (typeof input.apiKey !== "string" || input.apiKey.length < 8) {
      throw new GatewayConfigError("apiKey must be a string of at least 8 characters");
    }
    const allowedPrefixes = validateAllowedPrefixes(input.allowedPrefixes);
    const keyHashHex = sha256Hex(input.apiKey);
    for (const existing of this.keys.values()) {
      if (existing.keyHashHex === keyHashHex) {
        throw new GatewayConfigError("api key already registered");
      }
    }
    let id = input.id;
    if (id !== undefined) {
      if (typeof id !== "string" || id.length === 0) {
        throw new GatewayConfigError("id must be a non-empty string when set");
      }
      if (this.keys.has(id)) {
        throw new GatewayConfigError(`key id already exists: ${id}`);
      }
    } else {
      do {
        id = `key_${randomBytes(6).toString("hex")}`;
      } while (this.keys.has(id));
    }
    const record: KeyRecord = {
      id,
      label: input.label ?? "",
      keyHashHex,
      allowedPrefixes,
      createdAt: this.now(),
      revoked: false,
    };
    this.keys.set(id, record);
    this.usage.set(id, {
      keyId: id,
      label: record.label,
      totalRequests: 0,
      proxied: 0,
      rateLimited: 0,
      forbidden: 0,
      bannedRejections: 0,
      upstreamErrors: 0,
    });
    return {
      id,
      apiKey: input.apiKey,
      label: record.label,
      allowedPrefixes: [...allowedPrefixes],
      createdAt: record.createdAt,
    };
  }

  /** Generate a fresh API key (`gwk_…`) and register it. */
  createKey(input: { allowedPrefixes: string[]; label?: string }): CreatedKey {
    const apiKey = `gwk_${randomBytes(24).toString("base64url")}`;
    const created = this.addKey({
      apiKey,
      allowedPrefixes: input.allowedPrefixes,
      ...(input.label !== undefined ? { label: input.label } : {}),
    });
    return created;
  }

  /** Revoke a key. Returns false when the id is unknown. */
  revokeKey(id: string): boolean {
    const record = this.keys.get(id);
    if (record === undefined) return false;
    record.revoked = true;
    return true;
  }

  /** Key metadata. Never includes plaintext keys or hashes. */
  listKeys(): KeyInfo[] {
    return [...this.keys.values()].map((k) => ({
      id: k.id,
      label: k.label,
      allowedPrefixes: [...k.allowedPrefixes],
      createdAt: k.createdAt,
      revoked: k.revoked,
    }));
  }

  // ------------------------------------------------------------- metering

  usageFor(keyId: string): KeyUsage | undefined {
    const u = this.usage.get(keyId);
    return u === undefined ? undefined : { ...u };
  }

  allUsage(): KeyUsage[] {
    return [...this.usage.values()].map((u) => ({ ...u }));
  }

  usageLog(): UsageLogEntry[] {
    return this.log.map((e) => ({ ...e }));
  }

  /** The usage log as JSON Lines: one JSON object per gateway decision. */
  usageLogJsonl(): string {
    return this.log.map((e) => JSON.stringify(e)).join("\n");
  }

  // ----------------------------------------------------------------- bans

  /** Active bans only; expired bans are pruned (auto-unban). */
  listBans(): Ban[] {
    const out: Ban[] = [];
    for (const keyId of [...this.bans.keys()]) {
      const ban = this.activeBan(keyId);
      if (ban !== undefined) out.push({ ...ban });
    }
    return out;
  }

  /** Lift a ban early. Returns false when the key has no active ban. */
  unban(keyId: string): boolean {
    if (this.activeBan(keyId) === undefined) return false;
    this.bans.delete(keyId);
    this.abuseStates.delete(keyId);
    return true;
  }

  private activeBan(keyId: string): Ban | undefined {
    const ban = this.bans.get(keyId);
    if (ban === undefined) return undefined;
    if (this.now() < ban.expiresAt) return ban;
    // Expired: auto-unban with a clean abuse slate so stale window events
    // cannot immediately re-ban the key.
    this.bans.delete(keyId);
    this.abuseStates.delete(keyId);
    return undefined;
  }

  private createBan(keyId: string, reason: BanReason, detail: string): Ban {
    const bannedAt = this.now();
    const ban: Ban = {
      keyId,
      reason,
      bannedAt,
      expiresAt: bannedAt + this.abuse.banDurationMs,
      detail,
    };
    this.bans.set(keyId, ban);
    return ban;
  }

  // --------------------------------------------------------------- handle

  async handle(req: GatewayRequest): Promise<GatewayResponse> {
    const method = (req.method ?? "").toUpperCase();
    const rawPath = typeof req.path === "string" && req.path.length > 0 ? req.path : "/";
    const path = rawPath.split("?")[0] ?? "/";
    const headers = normalizeHeaders(req.headers);
    const body = req.body ?? "";

    if (path === "/admin" || path.startsWith("/admin/")) {
      return this.handleAdmin(method, path, headers, body);
    }

    // 1. Authenticate. Unknown, missing, and revoked keys are indistinguishable.
    const presented = headers["x-api-key"];
    const key = presented === undefined ? undefined : this.authenticate(presented);
    if (key === undefined) {
      this.record(null, method, path, null, 401, "unauthorized");
      return errorResponse(401, "UNAUTHORIZED", "missing or invalid API key");
    }
    const usage = this.usage.get(key.id);
    if (usage !== undefined) usage.totalRequests += 1;

    // 2. Ban check (key-wide, before routing).
    const ban = this.activeBan(key.id);
    if (ban !== undefined) {
      if (usage !== undefined) usage.bannedRejections += 1;
      this.record(key.id, method, path, null, 403, "banned");
      return bannedResponse(ban, this.now());
    }

    // 3. Route match (longest prefix wins).
    const route = this.matchRoute(path);
    if (route === undefined) {
      this.record(key.id, method, path, null, 404, "no_route");
      return errorResponse(404, "NO_ROUTE", `no route matches ${path}`);
    }

    // 4. Method allowlist.
    if (
      route.methods !== undefined &&
      !route.methods.some((m) => m.toUpperCase() === method)
    ) {
      this.record(key.id, method, path, route.prefix, 405, "method_not_allowed");
      return errorResponse(
        405,
        "METHOD_NOT_ALLOWED",
        `${method} is not allowed on ${route.prefix}`,
        { allow: route.methods.map((m) => m.toUpperCase()).join(", ") },
      );
    }

    // 5. Per-key route permission.
    if (!key.allowedPrefixes.includes("*") && !key.allowedPrefixes.includes(route.prefix)) {
      if (usage !== undefined) usage.forbidden += 1;
      this.record(key.id, method, path, route.prefix, 403, "forbidden");
      return errorResponse(
        403,
        "FORBIDDEN_ROUTE",
        `key ${key.id} is not permitted to call ${route.prefix}`,
      );
    }

    // 6. Burst heuristic: count this authorized attempt, then judge.
    const state = this.abuseState(key.id);
    this.pruneAbuse(state);
    state.attempts.push(this.now());
    if (state.attempts.length > this.abuse.burstLimit) {
      const created = this.createBan(
        key.id,
        "BURST",
        `${state.attempts.length} authorized attempts within ${this.abuse.windowMs}ms (limit ${this.abuse.burstLimit})`,
      );
      if (usage !== undefined) usage.bannedRejections += 1;
      this.record(key.id, method, path, route.prefix, 403, "banned");
      return bannedResponse(created, this.now());
    }

    // 7. Token bucket per (key, route).
    const limit = route.rateLimit ?? this.defaultRateLimit;
    const bucket = this.consumeToken(key.id, route.prefix, limit);
    const rateHeaders: Record<string, string> = {
      "x-ratelimit-limit": String(limit.capacity),
      "x-ratelimit-remaining": String(Math.floor(Math.max(0, bucket.tokens))),
      "x-gateway-route": route.prefix,
    };
    if (!bucket.allowed) {
      if (usage !== undefined) usage.rateLimited += 1;
      this.record(key.id, method, path, route.prefix, 429, "rate_limited");
      return errorResponse(429, "RATE_LIMITED", "rate limit exceeded", {
        ...rateHeaders,
        "retry-after": String(bucket.retryAfterSeconds),
      });
    }

    // 8. Proxy to the upstream.
    const upstream = this.upstreams[route.upstream];
    const upstreamPath =
      route.prefix === "/" ? path : path.slice(route.prefix.length) || "/";
    let upstreamResponse: UpstreamResponse;
    try {
      upstreamResponse = await upstream!({
        method,
        path,
        upstreamPath,
        routePrefix: route.prefix,
        headers,
        body,
        keyId: key.id,
      });
    } catch {
      if (usage !== undefined) {
        usage.proxied += 1;
        usage.upstreamErrors += 1;
      }
      this.recordOutcome(key.id, true);
      this.record(key.id, method, path, route.prefix, 502, "upstream_error");
      return errorResponse(502, "UPSTREAM_ERROR", "upstream request failed", rateHeaders);
    }

    const status = upstreamResponse.status;
    const isError = status >= 500;
    if (usage !== undefined) {
      usage.proxied += 1;
      if (isError) usage.upstreamErrors += 1;
    }
    this.recordOutcome(key.id, isError);
    this.record(key.id, method, path, route.prefix, status, "proxied");
    return {
      status,
      headers: { ...(upstreamResponse.headers ?? {}), ...rateHeaders },
      body: upstreamResponse.body ?? "",
    };
  }

  // -------------------------------------------------------------- internals

  private authenticate(presented: string): KeyRecord | undefined {
    let matched: KeyRecord | undefined;
    for (const record of this.keys.values()) {
      if (hashEquals(record.keyHashHex, presented)) matched = record;
    }
    if (matched === undefined || matched.revoked) return undefined;
    return matched;
  }

  private matchRoute(path: string): RouteConfig | undefined {
    let best: RouteConfig | undefined;
    for (const route of this.routes) {
      const matches =
        route.prefix === "/"
          ? path.startsWith("/")
          : path === route.prefix || path.startsWith(`${route.prefix}/`);
      if (matches && (best === undefined || route.prefix.length > best.prefix.length)) {
        best = route;
      }
    }
    return best;
  }

  private consumeToken(
    keyId: string,
    routePrefix: string,
    limit: RateLimitConfig,
  ): { allowed: boolean; tokens: number; retryAfterSeconds: number } {
    const bucketKey = `${keyId}\n${routePrefix}`;
    const nowMs = this.now();
    let bucket = this.buckets.get(bucketKey);
    if (bucket === undefined) {
      bucket = { tokens: limit.capacity, lastRefillAt: nowMs };
      this.buckets.set(bucketKey, bucket);
    }
    const elapsedSeconds = Math.max(0, (nowMs - bucket.lastRefillAt) / 1000);
    bucket.tokens = Math.min(
      limit.capacity,
      bucket.tokens + elapsedSeconds * limit.refillPerSecond,
    );
    bucket.lastRefillAt = nowMs;
    if (bucket.tokens >= 1) {
      bucket.tokens -= 1;
      return { allowed: true, tokens: bucket.tokens, retryAfterSeconds: 0 };
    }
    const retryAfterSeconds = Math.max(
      1,
      Math.ceil((1 - bucket.tokens) / limit.refillPerSecond),
    );
    return { allowed: false, tokens: bucket.tokens, retryAfterSeconds };
  }

  private abuseState(keyId: string): AbuseState {
    let state = this.abuseStates.get(keyId);
    if (state === undefined) {
      state = { attempts: [], outcomes: [] };
      this.abuseStates.set(keyId, state);
    }
    return state;
  }

  private pruneAbuse(state: AbuseState): void {
    const cutoff = this.now() - this.abuse.windowMs;
    state.attempts = state.attempts.filter((ts) => ts > cutoff);
    state.outcomes = state.outcomes.filter((o) => o.ts > cutoff);
  }

  private recordOutcome(keyId: string, error: boolean): void {
    const state = this.abuseState(keyId);
    this.pruneAbuse(state);
    state.outcomes.push({ ts: this.now(), error });
    if (state.outcomes.length < this.abuse.errorMinSamples) return;
    const errors = state.outcomes.filter((o) => o.error).length;
    const rate = errors / state.outcomes.length;
    if (rate >= this.abuse.errorRateThreshold) {
      this.createBan(
        keyId,
        "UPSTREAM_ERROR_RATE",
        `${errors}/${state.outcomes.length} upstream errors within ${this.abuse.windowMs}ms (threshold ${this.abuse.errorRateThreshold})`,
      );
    }
  }

  private record(
    keyId: string | null,
    method: string,
    path: string,
    route: string | null,
    status: number,
    outcome: string,
  ): void {
    const entry: UsageLogEntry = {
      ts: this.now(),
      keyId,
      method,
      path,
      route,
      status,
      outcome,
    };
    this.log.push(entry);
    this.onUsage?.(entry);
  }

  // ---------------------------------------------------------------- admin

  private handleAdmin(
    method: string,
    path: string,
    headers: Record<string, string>,
    body: string,
  ): GatewayResponse {
    if (this.adminKeyHashHex === undefined) {
      return errorResponse(404, "ADMIN_DISABLED", "admin endpoints are not enabled");
    }
    const presented = headers["x-admin-key"];
    if (presented === undefined || !hashEquals(this.adminKeyHashHex, presented)) {
      return errorResponse(401, "UNAUTHORIZED", "missing or invalid admin key");
    }

    const segments = path.split("/").filter((s) => s.length > 0);
    // segments[0] === "admin"
    if (segments.length === 2 && segments[1] === "keys") {
      if (method === "POST") return this.adminCreateKey(body);
      if (method === "GET") return jsonResponse(200, { keys: this.listKeys() });
    }
    if (segments.length === 3 && segments[1] === "keys" && method === "DELETE") {
      const id = segments[2]!;
      if (!this.revokeKey(id)) {
        return errorResponse(404, "NOT_FOUND", `unknown key id: ${id}`);
      }
      return jsonResponse(200, { id, revoked: true });
    }
    if (segments.length === 2 && segments[1] === "usage" && method === "GET") {
      return jsonResponse(200, { keys: this.allUsage() });
    }
    if (segments.length === 3 && segments[1] === "usage" && method === "GET") {
      const usage = this.usageFor(segments[2]!);
      if (usage === undefined) {
        return errorResponse(404, "NOT_FOUND", `unknown key id: ${segments[2]}`);
      }
      return jsonResponse(200, usage);
    }
    if (segments.length === 2 && segments[1] === "bans" && method === "GET") {
      return jsonResponse(200, { bans: this.listBans() });
    }
    if (segments.length === 3 && segments[1] === "bans" && method === "DELETE") {
      const id = segments[2]!;
      if (!this.unban(id)) {
        return errorResponse(404, "NOT_FOUND", `no active ban for key id: ${id}`);
      }
      return jsonResponse(200, { keyId: id, unbanned: true });
    }
    return errorResponse(404, "NOT_FOUND", `no admin endpoint matches ${method} ${path}`);
  }

  private adminCreateKey(body: string): GatewayResponse {
    let parsed: unknown;
    try {
      parsed = JSON.parse(body);
    } catch {
      return errorResponse(400, "INVALID_JSON", "request body is not valid JSON");
    }
    if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
      return errorResponse(400, "VALIDATION", "request body must be a JSON object");
    }
    const obj = parsed as Record<string, unknown>;
    try {
      const allowedPrefixes = validateAllowedPrefixes(obj["allowedPrefixes"]);
      const label =
        obj["label"] === undefined
          ? undefined
          : typeof obj["label"] === "string"
            ? obj["label"]
            : (() => {
                throw new GatewayConfigError("label must be a string when set");
              })();
      let created: CreatedKey;
      if (obj["apiKey"] !== undefined) {
        if (typeof obj["apiKey"] !== "string") {
          throw new GatewayConfigError("apiKey must be a string when set");
        }
        created = this.addKey({
          apiKey: obj["apiKey"],
          allowedPrefixes,
          ...(label !== undefined ? { label } : {}),
        });
      } else {
        created = this.createKey({
          allowedPrefixes,
          ...(label !== undefined ? { label } : {}),
        });
      }
      return jsonResponse(201, created);
    } catch (err) {
      if (err instanceof GatewayConfigError) {
        const status = err.message.includes("already") ? 409 : 400;
        const code = status === 409 ? "KEY_EXISTS" : "VALIDATION";
        return errorResponse(status, code, err.message);
      }
      throw err;
    }
  }
}

function normalizeHeaders(
  headers: Record<string, string | string[] | undefined> | undefined,
): Record<string, string> {
  const out: Record<string, string> = {};
  if (headers === undefined) return out;
  for (const [name, value] of Object.entries(headers)) {
    if (value === undefined) continue;
    out[name.toLowerCase()] = Array.isArray(value) ? value.join(", ") : value;
  }
  return out;
}

function jsonResponse(status: number, payload: unknown): GatewayResponse {
  return {
    status,
    headers: { "content-type": "application/json" },
    body: JSON.stringify(payload),
  };
}

function errorResponse(
  status: number,
  code: string,
  message: string,
  extraHeaders: Record<string, string> = {},
): GatewayResponse {
  return {
    status,
    headers: { "content-type": "application/json", ...extraHeaders },
    body: JSON.stringify({ error: { code, message } }),
  };
}

function bannedResponse(ban: Ban, nowMs: number): GatewayResponse {
  const retryAfterSeconds = Math.max(1, Math.ceil((ban.expiresAt - nowMs) / 1000));
  return {
    status: 403,
    headers: {
      "content-type": "application/json",
      "retry-after": String(retryAfterSeconds),
    },
    body: JSON.stringify({
      error: {
        code: "KEY_BANNED",
        message: `key ${ban.keyId} is temporarily banned (${ban.reason})`,
      },
      ban: { ...ban, retryAfterSeconds },
    }),
  };
}
