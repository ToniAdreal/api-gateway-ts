/**
 * Request-schema validation and OpenAPI 3.1 generation from one source.
 *
 * A route may declare a `requestSchema`: a hand-written subset of JSON
 * Schema (draft 2020-12 vocabulary, deliberately not the whole draft).
 * The gateway validates every request body on that route against the
 * schema before anything is forwarded, and `generateOpenApi()` emits
 * the very same schema object into the OpenAPI document's
 * `requestBody`. Because enforcement and documentation read the same
 * declaration, the published spec cannot drift from what the gateway
 * actually accepts: change the schema and both move together.
 *
 * Supported subset (anything else fails closed at configuration time):
 * `type` (single or union), `enum`, `properties`, `required`,
 * `additionalProperties` (boolean or schema), `items`, `minimum`,
 * `maximum`, `exclusiveMinimum`, `exclusiveMaximum`, `multipleOf`,
 * `minLength`, `maxLength`, `pattern`, `minItems`, `maxItems`,
 * `minProperties`, `maxProperties`, plus the annotations `title`,
 * `description`, `format`, `examples`, and `default`. `format` is annotation-only
 * (as in JSON Schema's default vocabulary): it is published in the
 * spec for SDK generators but never enforced.
 */

import {
  ContractConfigError,
  resolveContract,
  type RouteParameter,
} from "./contract.js";
import {
  DeprecationConfigError,
  resolveRouteVersion,
  type ResolvedRouteVersion,
  type RouteVersionConfig,
} from "./deprecation.js";

export type JsonSchemaType =
  | "object"
  | "array"
  | "string"
  | "number"
  | "integer"
  | "boolean"
  | "null";

export interface JsonSchema {
  type?: JsonSchemaType | JsonSchemaType[];
  enum?: unknown[];
  properties?: Record<string, JsonSchema>;
  required?: string[];
  additionalProperties?: boolean | JsonSchema;
  items?: JsonSchema;
  minimum?: number;
  maximum?: number;
  exclusiveMinimum?: number;
  exclusiveMaximum?: number;
  multipleOf?: number;
  minLength?: number;
  maxLength?: number;
  pattern?: string;
  minItems?: number;
  maxItems?: number;
  minProperties?: number;
  maxProperties?: number;
  title?: string;
  description?: string;
  /** Annotation only: published in the spec, never enforced. */
  format?: string;
  /**
   * Default value. For contract parameters the gateway fills it when
   * an optional parameter is absent (validated at construction); on a
   * request-body schema it is annotation only, like `format`.
   */
  default?: unknown;
  examples?: unknown[];
}

export interface SchemaViolation {
  /** JSON path of the offending value, e.g. "$.items[0].amount". */
  path: string;
  /** The schema keyword that failed, e.g. "required" or "minimum". */
  keyword: string;
  message: string;
}

export class SchemaConfigError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "SchemaConfigError";
  }
}

const SCHEMA_TYPES: ReadonlySet<string> = new Set([
  "object",
  "array",
  "string",
  "number",
  "integer",
  "boolean",
  "null",
]);

const SCHEMA_KEYS: ReadonlySet<string> = new Set([
  "type",
  "enum",
  "properties",
  "required",
  "additionalProperties",
  "items",
  "minimum",
  "maximum",
  "exclusiveMinimum",
  "exclusiveMaximum",
  "multipleOf",
  "minLength",
  "maxLength",
  "pattern",
  "minItems",
  "maxItems",
  "minProperties",
  "maxProperties",
  "title",
  "description",
  "format",
  "examples",
  "default",
]);

const MAX_SCHEMA_DEPTH = 32;

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function isNonNegativeInteger(value: unknown): value is number {
  return typeof value === "number" && Number.isInteger(value) && value >= 0;
}

function isFiniteNumber(value: unknown): value is number {
  return typeof value === "number" && Number.isFinite(value);
}

/**
 * Fail-closed structural check of a schema declaration. Unknown
 * keywords, malformed bounds, uncompilable patterns, and cyclic or
 * over-deep schemas are configuration errors, so a typo can never
 * silently weaken enforcement.
 */
export function assertValidJsonSchema(schema: unknown, where = "requestSchema"): void {
  assertSchemaNode(schema, where, 0, new Set());
}

function assertSchemaNode(
  schema: unknown,
  where: string,
  depth: number,
  seen: Set<object>,
): void {
  if (!isPlainObject(schema)) {
    throw new SchemaConfigError(`${where}: schema must be an object`);
  }
  if (depth > MAX_SCHEMA_DEPTH) {
    throw new SchemaConfigError(`${where}: schema nesting exceeds ${MAX_SCHEMA_DEPTH} levels`);
  }
  if (seen.has(schema)) {
    throw new SchemaConfigError(`${where}: schema must not contain cycles`);
  }
  seen.add(schema);
  try {
    for (const key of Object.keys(schema)) {
      if (!SCHEMA_KEYS.has(key)) {
        throw new SchemaConfigError(`${where}: unsupported schema keyword "${key}"`);
      }
    }
    const s = schema as JsonSchema;

    if (s.type !== undefined) {
      const types = Array.isArray(s.type) ? s.type : [s.type];
      if (types.length === 0) {
        throw new SchemaConfigError(`${where}: type must not be an empty array`);
      }
      const seenTypes = new Set<string>();
      for (const t of types) {
        if (typeof t !== "string" || !SCHEMA_TYPES.has(t)) {
          throw new SchemaConfigError(`${where}: unknown type ${JSON.stringify(t)}`);
        }
        if (seenTypes.has(t)) {
          throw new SchemaConfigError(`${where}: duplicate type "${t}"`);
        }
        seenTypes.add(t);
      }
    }

    if (s.enum !== undefined) {
      if (!Array.isArray(s.enum) || s.enum.length === 0) {
        throw new SchemaConfigError(`${where}: enum must be a non-empty array`);
      }
    }

    if (s.required !== undefined) {
      if (!Array.isArray(s.required)) {
        throw new SchemaConfigError(`${where}: required must be an array of strings`);
      }
      const seenRequired = new Set<string>();
      for (const name of s.required) {
        if (typeof name !== "string" || name.length === 0) {
          throw new SchemaConfigError(`${where}: required entries must be non-empty strings`);
        }
        if (seenRequired.has(name)) {
          throw new SchemaConfigError(`${where}: duplicate required entry "${name}"`);
        }
        seenRequired.add(name);
      }
    }

    if (s.properties !== undefined) {
      if (!isPlainObject(s.properties)) {
        throw new SchemaConfigError(`${where}: properties must be an object`);
      }
      for (const [name, sub] of Object.entries(s.properties)) {
        assertSchemaNode(sub, `${where}.properties.${name}`, depth + 1, seen);
      }
    }

    if (s.additionalProperties !== undefined && typeof s.additionalProperties !== "boolean") {
      assertSchemaNode(s.additionalProperties, `${where}.additionalProperties`, depth + 1, seen);
    }
    if (s.items !== undefined) {
      assertSchemaNode(s.items, `${where}.items`, depth + 1, seen);
    }

    for (const key of ["minimum", "maximum", "exclusiveMinimum", "exclusiveMaximum"] as const) {
      if (s[key] !== undefined && !isFiniteNumber(s[key])) {
        throw new SchemaConfigError(`${where}: ${key} must be a finite number`);
      }
    }
    if (s.minimum !== undefined && s.maximum !== undefined && s.minimum > s.maximum) {
      throw new SchemaConfigError(`${where}: minimum must not exceed maximum`);
    }
    if (
      s.exclusiveMinimum !== undefined &&
      s.exclusiveMaximum !== undefined &&
      s.exclusiveMinimum >= s.exclusiveMaximum
    ) {
      throw new SchemaConfigError(`${where}: exclusiveMinimum must be below exclusiveMaximum`);
    }
    if (s.multipleOf !== undefined && (!isFiniteNumber(s.multipleOf) || s.multipleOf <= 0)) {
      throw new SchemaConfigError(`${where}: multipleOf must be a positive finite number`);
    }

    for (const key of [
      "minLength",
      "maxLength",
      "minItems",
      "maxItems",
      "minProperties",
      "maxProperties",
    ] as const) {
      if (s[key] !== undefined && !isNonNegativeInteger(s[key])) {
        throw new SchemaConfigError(`${where}: ${key} must be a non-negative integer`);
      }
    }
    if (s.minLength !== undefined && s.maxLength !== undefined && s.minLength > s.maxLength) {
      throw new SchemaConfigError(`${where}: minLength must not exceed maxLength`);
    }
    if (s.minItems !== undefined && s.maxItems !== undefined && s.minItems > s.maxItems) {
      throw new SchemaConfigError(`${where}: minItems must not exceed maxItems`);
    }
    if (
      s.minProperties !== undefined &&
      s.maxProperties !== undefined &&
      s.minProperties > s.maxProperties
    ) {
      throw new SchemaConfigError(`${where}: minProperties must not exceed maxProperties`);
    }

    if (s.pattern !== undefined) {
      if (typeof s.pattern !== "string") {
        throw new SchemaConfigError(`${where}: pattern must be a string`);
      }
      try {
        new RegExp(s.pattern);
      } catch {
        throw new SchemaConfigError(`${where}: pattern does not compile: ${s.pattern}`);
      }
    }

    for (const key of ["title", "description", "format"] as const) {
      if (s[key] !== undefined && typeof s[key] !== "string") {
        throw new SchemaConfigError(`${where}: ${key} must be a string`);
      }
    }
    if (s.examples !== undefined && !Array.isArray(s.examples)) {
      throw new SchemaConfigError(`${where}: examples must be an array`);
    }
  } finally {
    seen.delete(schema);
  }
}

function typeOfValue(value: unknown): JsonSchemaType {
  if (value === null) return "null";
  if (Array.isArray(value)) return "array";
  if (typeof value === "number") return Number.isInteger(value) ? "integer" : "number";
  if (typeof value === "object") return "object";
  return typeof value as JsonSchemaType;
}

function matchesType(value: unknown, type: JsonSchemaType): boolean {
  switch (type) {
    case "object":
      return isPlainObject(value);
    case "array":
      return Array.isArray(value);
    case "string":
      return typeof value === "string";
    case "number":
      return typeof value === "number" && Number.isFinite(value);
    case "integer":
      return typeof value === "number" && Number.isInteger(value);
    case "boolean":
      return typeof value === "boolean";
    case "null":
      return value === null;
  }
}

function deepEqual(a: unknown, b: unknown): boolean {
  if (Object.is(a, b)) return true;
  if (Array.isArray(a) && Array.isArray(b)) {
    return a.length === b.length && a.every((item, i) => deepEqual(item, b[i]));
  }
  if (isPlainObject(a) && isPlainObject(b)) {
    const aKeys = Object.keys(a);
    const bKeys = Object.keys(b);
    return (
      aKeys.length === bKeys.length &&
      aKeys.every((key) => Object.hasOwn(b, key) && deepEqual(a[key], b[key]))
    );
  }
  return false;
}

/**
 * Validate a parsed JSON value against a schema from the supported
 * subset. Returns every violation found (empty array = valid), in a
 * deterministic order: type and enum first, then numeric, string,
 * array, and object keywords. Keywords only apply to values of the
 * relevant JSON type, matching JSON Schema semantics. The schema is
 * assumed to have passed `assertValidJsonSchema`.
 */
export function validateAgainstSchema(value: unknown, schema: JsonSchema): SchemaViolation[] {
  const violations: SchemaViolation[] = [];
  validateNode(value, schema, "$", violations);
  return violations;
}

function validateNode(
  value: unknown,
  schema: JsonSchema,
  path: string,
  out: SchemaViolation[],
): void {
  if (schema.type !== undefined) {
    const types = Array.isArray(schema.type) ? schema.type : [schema.type];
    if (!types.some((t) => matchesType(value, t))) {
      out.push({
        path,
        keyword: "type",
        message: `expected ${types.join(" or ")}, got ${typeOfValue(value)}`,
      });
      // A wrong-typed value would only produce cascading noise from the
      // remaining keywords; the type violation is the actionable signal.
      return;
    }
  }

  if (schema.enum !== undefined && !schema.enum.some((allowed) => deepEqual(value, allowed))) {
    out.push({
      path,
      keyword: "enum",
      message: `value is not one of the allowed enum values`,
    });
  }

  if (typeof value === "number" && Number.isFinite(value)) {
    if (schema.minimum !== undefined && value < schema.minimum) {
      out.push({ path, keyword: "minimum", message: `${value} is below minimum ${schema.minimum}` });
    }
    if (schema.maximum !== undefined && value > schema.maximum) {
      out.push({ path, keyword: "maximum", message: `${value} exceeds maximum ${schema.maximum}` });
    }
    if (schema.exclusiveMinimum !== undefined && value <= schema.exclusiveMinimum) {
      out.push({
        path,
        keyword: "exclusiveMinimum",
        message: `${value} must be greater than ${schema.exclusiveMinimum}`,
      });
    }
    if (schema.exclusiveMaximum !== undefined && value >= schema.exclusiveMaximum) {
      out.push({
        path,
        keyword: "exclusiveMaximum",
        message: `${value} must be less than ${schema.exclusiveMaximum}`,
      });
    }
    if (schema.multipleOf !== undefined) {
      const quotient = value / schema.multipleOf;
      if (Math.abs(quotient - Math.round(quotient)) > 1e-9) {
        out.push({
          path,
          keyword: "multipleOf",
          message: `${value} is not a multiple of ${schema.multipleOf}`,
        });
      }
    }
  }

  if (typeof value === "string") {
    if (schema.minLength !== undefined && value.length < schema.minLength) {
      out.push({
        path,
        keyword: "minLength",
        message: `string length ${value.length} is below minLength ${schema.minLength}`,
      });
    }
    if (schema.maxLength !== undefined && value.length > schema.maxLength) {
      out.push({
        path,
        keyword: "maxLength",
        message: `string length ${value.length} exceeds maxLength ${schema.maxLength}`,
      });
    }
    if (schema.pattern !== undefined && !new RegExp(schema.pattern).test(value)) {
      out.push({
        path,
        keyword: "pattern",
        message: `string does not match pattern ${schema.pattern}`,
      });
    }
  }

  if (Array.isArray(value)) {
    if (schema.minItems !== undefined && value.length < schema.minItems) {
      out.push({
        path,
        keyword: "minItems",
        message: `array has ${value.length} items, below minItems ${schema.minItems}`,
      });
    }
    if (schema.maxItems !== undefined && value.length > schema.maxItems) {
      out.push({
        path,
        keyword: "maxItems",
        message: `array has ${value.length} items, above maxItems ${schema.maxItems}`,
      });
    }
    if (schema.items !== undefined) {
      value.forEach((item, index) => {
        validateNode(item, schema.items!, `${path}[${index}]`, out);
      });
    }
  }

  if (isPlainObject(value)) {
    const keys = Object.keys(value);
    if (schema.minProperties !== undefined && keys.length < schema.minProperties) {
      out.push({
        path,
        keyword: "minProperties",
        message: `object has ${keys.length} properties, below minProperties ${schema.minProperties}`,
      });
    }
    if (schema.maxProperties !== undefined && keys.length > schema.maxProperties) {
      out.push({
        path,
        keyword: "maxProperties",
        message: `object has ${keys.length} properties, above maxProperties ${schema.maxProperties}`,
      });
    }
    for (const name of schema.required ?? []) {
      if (!Object.hasOwn(value, name)) {
        out.push({
          path: `${path}.${name}`,
          keyword: "required",
          message: `missing required property "${name}"`,
        });
      }
    }
    const properties = schema.properties ?? {};
    for (const key of keys) {
      const childPath = `${path}.${key}`;
      const propertySchema = properties[key];
      if (propertySchema !== undefined) {
        validateNode(value[key], propertySchema, childPath, out);
      } else if (schema.additionalProperties === false) {
        out.push({
          path: childPath,
          keyword: "additionalProperties",
          message: `unknown property "${key}" is not allowed`,
        });
      } else if (isPlainObject(schema.additionalProperties)) {
        validateNode(value[key], schema.additionalProperties, childPath, out);
      }
    }
  }
}

// ------------------------------------------------------------ OpenAPI

export interface OpenApiInfo {
  title: string;
  version: string;
  description?: string;
}

/** The route fields the OpenAPI generator reads. `RouteConfig` satisfies it. */
export interface OpenApiRoute {
  prefix: string;
  upstream?: string;
  methods?: string[];
  requestSchema?: JsonSchema;
  /**
   * Query/header parameter contract the gateway enforces before
   * forwarding; emitted as the operation's `parameters`. See
   * `contract.ts`.
   */
  parameters?: RouteParameter[];
  /** Reject undeclared query parameters instead of ignoring them. */
  strictQueryParameters?: boolean;
  summary?: string;
  description?: string;
  tags?: string[];
  /** Upstream responses to document, status code -> description. */
  responses?: Record<string, string>;
  /** Presence enables 503/504 gateway responses in the spec. */
  resilience?: { timeoutMs?: number };
  /**
   * Presence enables the pool-exhaustion 503 in the spec: every
   * pool member ejected answers `UPSTREAM_POOL_EXHAUSTED`,
   * distinct from the breaker's `CIRCUIT_OPEN`.
   */
  pool?: { members: { upstream: string }[] };
  /**
   * Presence of a canary pool enables the canary-exhaustion 503 in
   * the spec: every canary member ejected answers
   * `CANARY_POOL_EXHAUSTED` for canary-assigned callers (unless the
   * route falls back to stable).
   */
  canary?: { pool?: unknown; fallbackToStable?: boolean };
  /**
   * Presence declares the `Idempotency-Key` header parameter plus the
   * 409/422 dedupe responses in the spec.
   */
  idempotency?: { ttlMs?: number };
  /**
   * Credential track the gateway enforces on this route. `"jwt"`
   * declares the `BearerAuth` scheme (with `requiredScopes` as the
   * operation's scope list); `"either"` declares API-key OR bearer as
   * two alternative security requirements.
   */
  auth?: "api-key" | "jwt" | "mtls" | "oauth" | "either";
  /**
   * Bearer tracks an `"either"` route actually accepts (gateway
   * wiring presence). Omitted means the historical default: JWT
   * only. `"oauth"` adds the `OAuthBearerAuth` alternative.
   */
  bearerTracks?: readonly ("jwt" | "oauth")[];
  /**
   * Presence declares certificate callers are accepted on an
   * `"either"` route (gateway mTLS bindings configured), adding the
   * `MutualTlsAuth` alternative to the operation security. Binding
   * details are operator configuration and never published.
   */
  mtls?: true;
  /** Scopes a JWT token or certificate binding must carry on this route. */
  requiredScopes?: string[];
  /**
   * Version lifecycle the gateway enforces on this route. A declared
   * `deprecatedAt` marks every operation `deprecated: true` with
   * `x-deprecated-at`; a declared `sunsetAt` adds `x-sunset`, the
   * `410` response, and `x-successor-version` when a successor is
   * named — the same declaration `handle()` judges, so the spec's
   * lifecycle surface cannot drift from enforcement.
   */
  version?: RouteVersionConfig;
  /**
   * Presence declares that a CIDR allow/deny network policy gates
   * this route before authentication (`403 IP_NOT_ALLOWED`). The
   * ranges themselves are operator configuration and are never
   * published in the spec. See `ip-access.ts`.
   */
  ipAccess?: true;
}

export type OpenApiDocument = Record<string, unknown>;

const ALL_METHODS: readonly string[] = [
  "get",
  "post",
  "put",
  "patch",
  "delete",
  "head",
  "options",
];

function slug(prefix: string): string {
  const cleaned = prefix.replace(/[^a-zA-Z0-9]+/g, "_").replace(/^_+|_+$/g, "");
  return cleaned.length > 0 ? cleaned : "root";
}

function cloneSchema(schema: JsonSchema): JsonSchema {
  return JSON.parse(JSON.stringify(schema)) as JsonSchema;
}

function errorResponse(description: string, ref = "#/components/schemas/GatewayError") {
  return {
    description,
    content: { "application/json": { schema: { $ref: ref } } },
  };
}

/**
 * Generate an OpenAPI 3.1 document from a gateway route table.
 *
 * Gateway routes are prefixes, so each route yields two path items:
 * the prefix itself (`/api`) and its sub-path form (`/api/{path}`),
 * both carrying the same operations — the gateway forwards both. The
 * `requestBody` schema of every operation is the route's
 * `requestSchema` verbatim, which is exactly what the gateway
 * enforces before forwarding. Gateway-generated error responses are
 * derived from the route's own configuration (405 only when a method
 * allowlist exists, 422 only when a schema exists, 503/504 only when
 * resilience is configured), so the spec's error surface also tracks
 * enforcement. Admin endpoints are operator surface and are not part
 * of the generated document.
 */
export function generateOpenApi(
  routes: readonly OpenApiRoute[],
  info: OpenApiInfo,
): OpenApiDocument {
  if (typeof info.title !== "string" || info.title.length === 0) {
    throw new SchemaConfigError("openApi title must be a non-empty string");
  }
  if (typeof info.version !== "string" || info.version.length === 0) {
    throw new SchemaConfigError("openApi version must be a non-empty string");
  }
  if (!Array.isArray(routes) || routes.length === 0) {
    throw new SchemaConfigError("routes must be a non-empty array");
  }

  const paths: Record<string, Record<string, unknown>> = {};
  const seenPrefixes = new Set<string>();
  for (const route of routes) {
    if (typeof route.prefix !== "string" || !route.prefix.startsWith("/")) {
      throw new SchemaConfigError(`route prefix must start with "/": ${String(route.prefix)}`);
    }
    if (seenPrefixes.has(route.prefix)) {
      throw new SchemaConfigError(`duplicate route prefix: ${route.prefix}`);
    }
    seenPrefixes.add(route.prefix);
    if (route.requestSchema !== undefined) {
      assertValidJsonSchema(route.requestSchema, `route ${route.prefix} requestSchema`);
    }
    let contract;
    try {
      contract = resolveContract(
        route.parameters,
        route.strictQueryParameters,
        `route ${route.prefix}`,
      );
    } catch (err) {
      if (err instanceof ContractConfigError) throw new SchemaConfigError(err.message);
      throw err;
    }
    let routeVersion: ResolvedRouteVersion | undefined;
    if (route.version !== undefined) {
      try {
        routeVersion = resolveRouteVersion(
          route.version,
          `route ${route.prefix} version`,
        );
      } catch (err) {
        if (err instanceof DeprecationConfigError) {
          throw new SchemaConfigError(err.message);
        }
        throw err;
      }
    }

    const methods: string[] =
      route.methods !== undefined
        ? Array.from(new Set<string>(route.methods.map((m: string) => m.toLowerCase())))
        : ALL_METHODS.slice();
    const pathForms: { path: string; subpath: boolean }[] =
      route.prefix === "/"
        ? [
            { path: "/", subpath: false },
            { path: "/{path}", subpath: true },
          ]
        : [
            { path: route.prefix, subpath: false },
            { path: `${route.prefix}/{path}`, subpath: true },
          ];

    for (const form of pathForms) {
      const operations: Record<string, unknown> = {};
      for (const method of methods) {
        const responses: Record<string, unknown> = {};
        const upstreamResponses = route.responses ?? {
          "200": "Upstream response, proxied unchanged.",
        };
        for (const [status, description] of Object.entries(upstreamResponses)) {
          responses[status] = { description };
        }
        const authMode = route.auth ?? "api-key";
        responses["401"] = errorResponse(
          authMode === "jwt"
            ? "Missing or invalid JWT bearer token (JWT_MISSING_TOKEN / JWT_* verification codes)."
            : authMode === "oauth"
              ? "Missing or inactive OAuth bearer token (OAUTH_MISSING_TOKEN / TOKEN_* introspection codes)."
              : authMode === "mtls"
                ? "Missing or invalid client certificate (CERT_MISSING / CERT_* codes; AUTH_METHOD_MIXED when combined with another credential kind)."
                : authMode === "either"
                  ? "Missing or invalid API key, bearer token, or client certificate (UNAUTHORIZED / JWT_* / TOKEN_* / CERT_* codes)."
                  : "Missing or invalid API key (UNAUTHORIZED).",
        );
        responses["403"] = errorResponse(
          (route.ipAccess === true
            ? "Client address outside the route network policy (IP_NOT_ALLOWED, judged before authentication), "
            : "") +
            (route.requiredScopes !== undefined
              ? `${route.ipAccess === true ? "token" : "Token"} missing required scope(s) ${route.requiredScopes.join(", ")} (INSUFFICIENT_SCOPE), key not permitted on this route, or temporarily banned (FORBIDDEN_ROUTE / KEY_BANNED).`
              : `${route.ipAccess === true ? "key" : "Key"} not permitted on this route, or temporarily banned (FORBIDDEN_ROUTE / KEY_BANNED).`),
        );
        if (route.methods !== undefined) {
          responses["405"] = errorResponse(
            `Method not in the route allowlist (METHOD_NOT_ALLOWED): ${methods
              .map((m) => m.toUpperCase())
              .join(", ")}.`,
          );
        }
        const unprocessable: string[] = [];
        if (contract !== undefined) {
          unprocessable.push(
            "query/header parameters failed contract validation (CONTRACT_VIOLATION)",
          );
        }
        if (route.requestSchema !== undefined) {
          unprocessable.push("request body failed schema validation (SCHEMA_VIOLATION)");
        }
        if (route.idempotency !== undefined) {
          unprocessable.push(
            "the Idempotency-Key was already used with a different request (IDEMPOTENCY_KEY_REUSED)",
          );
        }
        if (unprocessable.length > 0) {
          const sentence =
            unprocessable.length === 1
              ? unprocessable[0]![0]!.toUpperCase() + unprocessable[0]!.slice(1)
              : unprocessable
                  .map((part, i) =>
                    i === 0 ? part[0]!.toUpperCase() + part.slice(1) : part,
                  )
                  .join(", or ");
          responses["422"] = errorResponse(
            `${sentence}; the upstream is never called.`,
            contract !== undefined || route.requestSchema !== undefined
              ? "#/components/schemas/GatewaySchemaError"
              : undefined,
          );
        }
        if (route.idempotency !== undefined) {
          responses["409"] = errorResponse(
            "A request with this Idempotency-Key is still executing (IDEMPOTENCY_IN_PROGRESS); retry shortly to replay its stored response.",
          );
        }
        if (routeVersion?.sunsetAtMs !== undefined) {
          responses["410"] = errorResponse(
            `API version ${routeVersion.version} removed at ${new Date(routeVersion.sunsetAtMs).toISOString()} (VERSION_SUNSET)${
              routeVersion.successor !== undefined
                ? `; migrate to ${routeVersion.successor}`
                : ""
            }.`,
          );
        }
        responses["429"] = errorResponse(
          "Rate limit exceeded (RATE_LIMITED), or tenant quota exceeded (QUOTA_EXCEEDED) when tenant quotas are configured.",
        );
        responses["502"] = errorResponse("Upstream request failed (UPSTREAM_ERROR).");
        const introspects =
          authMode === "oauth" ||
          (authMode === "either" &&
            (route.bearerTracks ?? ["jwt"]).includes("oauth"));
        if (
          route.resilience !== undefined ||
          route.pool !== undefined ||
          introspects ||
          (route.canary?.pool !== undefined && route.canary.fallbackToStable !== true)
        ) {
          const causes: string[] = [];
          if (introspects) {
            causes.push(
              "OAuth token introspection endpoint unavailable or malformed (INTROSPECTION_UNAVAILABLE / INTROSPECTION_MALFORMED, fail-closed)",
            );
          }
          if (route.resilience !== undefined) {
            causes.push("circuit breaker open for this route (CIRCUIT_OPEN)");
          }
          if (route.pool !== undefined) {
            causes.push(
              "every upstream pool member ejected (UPSTREAM_POOL_EXHAUSTED)",
            );
          }
          if (
            route.canary?.pool !== undefined &&
            route.canary.fallbackToStable !== true
          ) {
            causes.push(
              "every canary pool member ejected for canary-assigned callers (CANARY_POOL_EXHAUSTED)",
            );
          }
          responses["503"] = errorResponse(
            `Temporarily unavailable: ${causes.join(", or ")}.`,
          );
          if (route.resilience?.timeoutMs !== undefined) {
            responses["504"] = errorResponse("Upstream request timed out (UPSTREAM_TIMEOUT).");
          }
        }

        const operation: Record<string, unknown> = {
          operationId: `${method}_${slug(route.prefix)}${form.subpath ? "_subpath" : ""}`,
          summary:
            route.summary ??
            `${method.toUpperCase()} ${route.prefix}${form.subpath ? " sub-path" : ""}${
              route.upstream !== undefined ? ` (proxied to ${route.upstream})` : ""
            }`,
          responses,
          security:
            authMode === "jwt"
              ? [{ BearerAuth: [...(route.requiredScopes ?? [])] }]
              : authMode === "oauth"
                ? [{ OAuthBearerAuth: [...(route.requiredScopes ?? [])] }]
                : authMode === "mtls"
                  ? [{ MutualTlsAuth: [] }]
                  : authMode === "either"
                    ? [
                        { ApiKeyAuth: [] },
                        ...((route.bearerTracks ?? ["jwt"]).includes("jwt")
                          ? [{ BearerAuth: [...(route.requiredScopes ?? [])] }]
                          : []),
                        ...((route.bearerTracks ?? ["jwt"]).includes("oauth")
                          ? [{ OAuthBearerAuth: [...(route.requiredScopes ?? [])] }]
                          : []),
                        ...(route.mtls === true ? [{ MutualTlsAuth: [] }] : []),
                      ]
                    : [{ ApiKeyAuth: [] }],
        };
        if (route.description !== undefined) operation["description"] = route.description;
        if (routeVersion !== undefined) {
          operation["x-api-version"] = routeVersion.version;
          if (routeVersion.deprecatedAtMs !== undefined) {
            operation["deprecated"] = true;
            operation["x-deprecated-at"] = new Date(
              routeVersion.deprecatedAtMs,
            ).toISOString();
          }
          if (routeVersion.sunsetAtMs !== undefined) {
            operation["x-sunset"] = new Date(routeVersion.sunsetAtMs).toISOString();
          }
          if (routeVersion.successor !== undefined) {
            operation["x-successor-version"] = routeVersion.successor;
          }
        }
        if (route.tags !== undefined) operation["tags"] = [...route.tags];
        const parameters: Record<string, unknown>[] = [];
        if (form.subpath) {
          parameters.push({
            name: "path",
            in: "path",
            required: true,
            description:
              "Sub-path under the route prefix; forwarded to the upstream with the prefix stripped.",
            schema: { type: "string" },
          });
        }
        for (const parameter of contract?.parameters ?? []) {
          parameters.push({
            name: parameter.name,
            in: parameter.in,
            required: parameter.required,
            ...(parameter.description !== undefined
              ? { description: parameter.description }
              : {}),
            ...(parameter.deprecated ? { deprecated: true } : {}),
            ...(parameter.schema.type === "array"
              ? parameter.in === "query"
                ? { style: "form", explode: true }
                : { style: "simple", explode: false }
              : {}),
            schema: cloneSchema(parameter.schema),
          });
        }
        if (route.idempotency !== undefined) {
          parameters.push({
            name: "Idempotency-Key",
            in: "header",
            required: false,
            description:
              "Client-generated key making retries safe: the same key with the same request replays the stored response (Idempotent-Replay: true) instead of re-executing; the same key with a different request is rejected with 422 IDEMPOTENCY_KEY_REUSED.",
            schema: { type: "string", maxLength: 255 },
          });
        }
        if (parameters.length > 0) operation["parameters"] = parameters;
        if (route.requestSchema !== undefined) {
          operation["requestBody"] = {
            required: true,
            content: {
              "application/json": { schema: cloneSchema(route.requestSchema) },
            },
          };
        }
        operations[method] = operation;
      }
      paths[form.path] = operations;
    }
  }

  const usesJwt = routes.some(
    (r) =>
      r.auth === "jwt" ||
      (r.auth === "either" && (r.bearerTracks ?? ["jwt"]).includes("jwt")),
  );
  const usesOauth = routes.some(
    (r) =>
      r.auth === "oauth" ||
      (r.auth === "either" && (r.bearerTracks ?? ["jwt"]).includes("oauth")),
  );
  const usesMtls = routes.some((r) => r.auth === "mtls" || r.mtls === true);
  const document: OpenApiDocument = {
    openapi: "3.1.0",
    info: {
      title: info.title,
      version: info.version,
      ...(info.description !== undefined ? { description: info.description } : {}),
    },
    paths,
    components: {
      securitySchemes: {
        ApiKeyAuth: {
          type: "apiKey",
          in: "header",
          name: "x-api-key",
          description:
            "Gateway API key. Keys are stored only as SHA-256 hashes and bound to the route prefixes they may call.",
        },
        ...(usesJwt
          ? {
              BearerAuth: {
                type: "http",
                scheme: "bearer",
                bearerFormat: "JWT",
                description:
                  "OAuth 2.0 JWT bearer token, verified against the gateway's configured JWKS/secrets (HS256/RS256). Routes list their required scopes in the operation security requirement.",
              },
            }
          : {}),
        ...(usesOauth
          ? {
              OAuthBearerAuth: {
                type: "http",
                scheme: "bearer",
                description:
                  "Opaque OAuth 2.0 bearer token, validated against the issuer's RFC 7662 introspection endpoint (revocation-aware; positive answers cached only within a bounded TTL and never past token expiry). Routes list their required scopes in the operation security requirement.",
              },
            }
          : {}),
        ...(usesMtls
          ? {
              MutualTlsAuth: {
                type: "mutualTLS",
                description:
                  "Client certificate verified by the TLS terminator (mTLS handshake); the gateway binds the certificate fingerprint/SAN to a tenant and scopes and judges expiry and revocation. Presenting a second credential kind beside the certificate is rejected (AUTH_METHOD_MIXED).",
              },
            }
          : {}),
      },
      schemas: {
        GatewayError: {
          type: "object",
          required: ["error"],
          properties: {
            error: {
              type: "object",
              required: ["code", "message"],
              properties: {
                code: { type: "string" },
                message: { type: "string" },
              },
            },
          },
        },
        SchemaViolation: {
          type: "object",
          required: ["path", "keyword", "message"],
          properties: {
            path: { type: "string", examples: ["$.amount"] },
            keyword: { type: "string", examples: ["minimum"] },
            message: { type: "string" },
            parameter: {
              type: "object",
              required: ["name", "in"],
              properties: {
                name: { type: "string" },
                in: { type: "string", enum: ["query", "header"] },
              },
            },
          },
        },
        GatewaySchemaError: {
          type: "object",
          required: ["error"],
          properties: {
            error: {
              type: "object",
              required: ["code", "message", "violations"],
              properties: {
                code: { type: "string", enum: ["SCHEMA_VIOLATION", "CONTRACT_VIOLATION"] },
                message: { type: "string" },
                violations: {
                  type: "array",
                  items: { $ref: "#/components/schemas/SchemaViolation" },
                },
              },
            },
          },
        },
      },
    },
    security: [{ ApiKeyAuth: [] }],
  };
  return document;
}
