/**
 * OpenAPI contract request validation for query and header parameters.
 *
 * A route may declare `parameters`: the query-string and header inputs
 * its contract accepts, each with a JSON Schema (the subset in
 * `openapi.ts`). The gateway validates every request against that
 * declaration before idempotency replay, the response cache, quota,
 * the breaker, or the token bucket, so a contract violation executes
 * and consumes nothing; the very same declaration is emitted as the
 * operation's `parameters` in the generated OpenAPI 3.1 document, so
 * the published contract cannot drift from enforcement.
 *
 * Wire values are strings, so validation starts with strict coercion:
 * integers must be canonical decimal (`-?(0|[1-9]\d*)`, safe-integer
 * range), numbers must be JSON-number grammar, booleans are exactly
 * `true`/`false`, and strings pass through. Anything looser (`01`,
 * `1e3` for an integer, `yes`, ` 1`) is a type violation rather than
 * a guess. Array parameters use the OpenAPI defaults: query arrays
 * repeat the name (`?tag=a&tag=b`, form/explode), header arrays are
 * comma-joined (`x-tags: a,b`, simple). A scalar parameter presented
 * more than once is a violation, never silently first-or-last.
 *
 * Honest boundary: path parameters are not declarable — gateway
 * routes are prefixes and the sub-path is forwarded verbatim (the
 * generated document's `{path}` parameter). Cookie parameters are
 * likewise out of scope. `format` stays annotation-only, as in the
 * body-schema subset.
 */

import {
  assertValidJsonSchema,
  SchemaConfigError,
  validateAgainstSchema,
  type JsonSchema,
  type SchemaViolation,
} from "./openapi.js";

export type ParameterLocation = "query" | "header";

export interface RouteParameter {
  /** Parameter name as clients send it (header names match case-insensitively). */
  name: string;
  in: ParameterLocation;
  /** Missing required parameters are violations. Default false. */
  required?: boolean;
  description?: string;
  /** Published in the spec; requests still validate normally. */
  deprecated?: boolean;
  /**
   * Scalar schema (`string`/`integer`/`number`/`boolean`) or an array
   * of scalars. `type` must be declared explicitly, and a `default`
   * (validated against the schema at construction) fills the coerced
   * value when an optional parameter is absent.
   */
  schema: JsonSchema;
}

export interface ContractViolation extends SchemaViolation {
  parameter: { name: string; in: ParameterLocation };
}

export interface CoercedParameters {
  query: Record<string, unknown>;
  header: Record<string, unknown>;
}

export interface ContractVerdict {
  values: CoercedParameters;
  violations: ContractViolation[];
}

export interface ContractRouteStats {
  route: string;
  parameters: { name: string; in: ParameterLocation; required: boolean }[];
  strictQueryParameters: boolean;
  /** Requests judged against the contract (post-auth). */
  checked: number;
  accepted: number;
  rejected: number;
  /** Individual parameter violations across rejected requests. */
  violations: number;
}

export class ContractConfigError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "ContractConfigError";
  }
}

/** A parameter declaration with defaults applied and schema cloned. */
export interface ResolvedRouteParameter {
  name: string;
  in: ParameterLocation;
  required: boolean;
  description?: string;
  deprecated: boolean;
  schema: JsonSchema;
}

export interface ResolvedContract {
  parameters: ResolvedRouteParameter[];
  strictQueryParameters: boolean;
}

const PARAMETER_KEYS: ReadonlySet<string> = new Set([
  "name",
  "in",
  "required",
  "description",
  "deprecated",
  "schema",
]);

const SCALAR_TYPES: ReadonlySet<string> = new Set([
  "string",
  "integer",
  "number",
  "boolean",
]);

/**
 * Headers the gateway itself owns. Declaring one as a contract
 * parameter would let a route contract fight the auth, tracing, or
 * transport layers over the same wire input, so it fails closed.
 */
const RESERVED_HEADERS: ReadonlySet<string> = new Set([
  "x-api-key",
  "authorization",
  "idempotency-key",
  "x-admin-key",
  "host",
  "content-length",
  "content-type",
  "connection",
  "traceparent",
  "tracestate",
  "accept-encoding",
  "cookie",
]);

const QUERY_NAME = /^[A-Za-z0-9._~-]+$/;
const HEADER_NAME = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/;

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function assertParameterSchema(
  schema: JsonSchema,
  where: string,
  isItems: boolean,
): void {
  if (Array.isArray(schema.type) || schema.type === undefined) {
    throw new ContractConfigError(
      `${where}: parameter schema must declare exactly one type`,
    );
  }
  if (schema.type === "array") {
    if (isItems) {
      throw new ContractConfigError(`${where}: nested arrays are not supported`);
    }
    if (schema.items === undefined) {
      throw new ContractConfigError(
        `${where}: array parameters must declare an items schema`,
      );
    }
    assertParameterSchema(schema.items, `${where}.items`, true);
  } else if (!SCALAR_TYPES.has(schema.type)) {
    throw new ContractConfigError(
      `${where}: parameter type "${schema.type}" cannot be coerced from a wire string`,
    );
  }
  // Object-shaped keywords on a scalar/array parameter would be dead
  // config the operator believes is enforced; refuse them.
  for (const key of ["properties", "required", "additionalProperties"] as const) {
    if (schema[key] !== undefined) {
      throw new ContractConfigError(
        `${where}: "${key}" does not apply to a parameter schema`,
      );
    }
  }
  if (schema.enum !== undefined) {
    for (const allowed of schema.enum) {
      const { enum: _enum, ...withoutEnum } = schema;
      const bad = validateAgainstSchema(allowed, withoutEnum);
      if (bad.length > 0) {
        throw new ContractConfigError(
          `${where}: enum value ${JSON.stringify(allowed)} does not satisfy its own schema (${bad[0]!.keyword})`,
        );
      }
    }
  }
}

/**
 * Fail-closed structural check of a route's parameter contract.
 * Returns the resolved declaration (defaults applied, schemas
 * deep-cloned so later caller mutation cannot change enforcement).
 */
export function resolveContract(
  parameters: RouteParameter[] | undefined,
  strictQueryParameters: boolean | undefined,
  where: string,
): ResolvedContract | undefined {
  if (strictQueryParameters !== undefined && typeof strictQueryParameters !== "boolean") {
    throw new ContractConfigError(`${where} strictQueryParameters must be a boolean`);
  }
  if (parameters === undefined && strictQueryParameters !== true) return undefined;
  if (parameters !== undefined && !Array.isArray(parameters)) {
    throw new ContractConfigError(`${where} parameters must be an array`);
  }
  const resolved: ResolvedRouteParameter[] = [];
  const seen = new Set<string>();
  for (const [index, parameter] of (parameters ?? []).entries()) {
    const at = `${where} parameters[${index}]`;
    if (!isPlainObject(parameter)) {
      throw new ContractConfigError(`${at}: parameter must be an object`);
    }
    for (const key of Object.keys(parameter)) {
      if (!PARAMETER_KEYS.has(key)) {
        throw new ContractConfigError(`${at}: unsupported parameter key "${key}"`);
      }
    }
    const p = parameter as RouteParameter;
    if (p.in !== "query" && p.in !== "header") {
      throw new ContractConfigError(
        `${at}: "in" must be "query" or "header" (path and cookie parameters are not declarable on prefix routes)`,
      );
    }
    if (typeof p.name !== "string" || p.name.length === 0) {
      throw new ContractConfigError(`${at}: name must be a non-empty string`);
    }
    if (p.in === "query" && !QUERY_NAME.test(p.name)) {
      throw new ContractConfigError(
        `${at}: query parameter name "${p.name}" must match [A-Za-z0-9._~-]+`,
      );
    }
    if (p.in === "header") {
      if (!HEADER_NAME.test(p.name)) {
        throw new ContractConfigError(`${at}: "${p.name}" is not a valid header name`);
      }
      if (RESERVED_HEADERS.has(p.name.toLowerCase())) {
        throw new ContractConfigError(
          `${at}: header "${p.name}" is owned by the gateway and cannot be a contract parameter`,
        );
      }
    }
    const identity = `${p.in}:${p.in === "header" ? p.name.toLowerCase() : p.name}`;
    if (seen.has(identity)) {
      throw new ContractConfigError(`${at}: duplicate ${p.in} parameter "${p.name}"`);
    }
    seen.add(identity);
    for (const key of ["required", "deprecated"] as const) {
      if (p[key] !== undefined && typeof p[key] !== "boolean") {
        throw new ContractConfigError(`${at}: ${key} must be a boolean`);
      }
    }
    if (p.description !== undefined && typeof p.description !== "string") {
      throw new ContractConfigError(`${at}: description must be a string`);
    }
    if (!isPlainObject(p.schema)) {
      throw new ContractConfigError(`${at}: schema must be an object`);
    }
    try {
      assertValidJsonSchema(p.schema, `${at} schema`);
    } catch (err) {
      if (err instanceof SchemaConfigError) throw new ContractConfigError(err.message);
      throw err;
    }
    assertParameterSchema(p.schema, `${at} schema`, false);
    if (p.required === true && p.schema.default !== undefined) {
      throw new ContractConfigError(
        `${at}: a required parameter cannot declare a default (the default would never apply)`,
      );
    }
    if (p.schema.default !== undefined) {
      const bad = validateAgainstSchema(p.schema.default, p.schema);
      if (bad.length > 0) {
        throw new ContractConfigError(
          `${at}: default ${JSON.stringify(p.schema.default)} does not satisfy its schema (${bad[0]!.keyword})`,
        );
      }
    }
    resolved.push({
      name: p.name,
      in: p.in,
      required: p.required ?? false,
      ...(p.description !== undefined ? { description: p.description } : {}),
      deprecated: p.deprecated ?? false,
      schema: structuredClone(p.schema),
    });
  }
  return { parameters: resolved, strictQueryParameters: strictQueryParameters ?? false };
}

const INTEGER_WIRE = /^-?(0|[1-9]\d*)$/;
const NUMBER_WIRE = /^-?(0|[1-9]\d*)(\.\d+)?([eE][+-]?\d+)?$/;

type Coercion = { ok: true; value: unknown } | { ok: false };

function coerceScalar(raw: string, type: string): Coercion {
  switch (type) {
    case "string":
      return { ok: true, value: raw };
    case "integer": {
      if (!INTEGER_WIRE.test(raw)) return { ok: false };
      const value = Number(raw);
      return Number.isSafeInteger(value) ? { ok: true, value } : { ok: false };
    }
    case "number": {
      if (!NUMBER_WIRE.test(raw)) return { ok: false };
      const value = Number(raw);
      return Number.isFinite(value) ? { ok: true, value } : { ok: false };
    }
    case "boolean":
      if (raw === "true") return { ok: true, value: true };
      if (raw === "false") return { ok: true, value: false };
      return { ok: false };
    default:
      return { ok: false };
  }
}

function violation(
  parameter: ResolvedRouteParameter,
  path: string,
  keyword: string,
  message: string,
): ContractViolation {
  return { path, keyword, message, parameter: { name: parameter.name, in: parameter.in } };
}

/**
 * Judge one request against a resolved contract. `queryString` is the
 * raw query (no leading `?`); `headers` keys must already be
 * lower-cased. Returns every violation plus the coerced values
 * (defaults filled) for the parameters that were present and valid.
 */
export function validateContract(
  contract: ResolvedContract,
  queryString: string,
  headers: Record<string, string>,
): ContractVerdict {
  const violations: ContractViolation[] = [];
  const values: CoercedParameters = { query: {}, header: {} };

  const queryValues = new Map<string, string[]>();
  for (const [name, value] of new URLSearchParams(queryString)) {
    const list = queryValues.get(name);
    if (list === undefined) queryValues.set(name, [value]);
    else list.push(value);
  }

  if (contract.strictQueryParameters) {
    const declared = new Set(
      contract.parameters.filter((p) => p.in === "query").map((p) => p.name),
    );
    for (const name of queryValues.keys()) {
      if (!declared.has(name)) {
        violations.push({
          path: `$.query.${name}`,
          keyword: "unknownParameter",
          message: `query parameter "${name}" is not declared in the route contract`,
          parameter: { name, in: "query" },
        });
      }
    }
  }

  for (const parameter of contract.parameters) {
    const basePath = `$.${parameter.in}.${parameter.name}`;
    let rawValues: string[] | undefined;
    if (parameter.in === "query") {
      rawValues = queryValues.get(parameter.name);
    } else {
      const raw = headers[parameter.name.toLowerCase()];
      rawValues = raw === undefined ? undefined : [raw];
    }

    if (rawValues === undefined) {
      if (parameter.required) {
        violations.push(
          violation(
            parameter,
            basePath,
            "required",
            `missing required ${parameter.in} parameter "${parameter.name}"`,
          ),
        );
      } else if (parameter.schema.default !== undefined) {
        values[parameter.in][parameter.name] = structuredClone(parameter.schema.default);
      }
      continue;
    }

    const schema = parameter.schema;
    if (schema.type === "array") {
      // Query arrays repeat the name; a header array arrives as one
      // comma-joined value (the transport already joined repeats).
      const wireItems =
        parameter.in === "header"
          ? rawValues[0]!.split(",").map((item) => item.trim())
          : rawValues;
      const coerced: unknown[] = [];
      let failed = false;
      wireItems.forEach((raw, index) => {
        const result = coerceScalar(raw, schema.items!.type as string);
        if (!result.ok) {
          failed = true;
          violations.push(
            violation(
              parameter,
              `${basePath}[${index}]`,
              "type",
              `expected ${schema.items!.type}, got ${JSON.stringify(raw)}`,
            ),
          );
        } else {
          coerced.push(result.value);
        }
      });
      if (failed) continue;
      const schemaViolations = validateAgainstSchema(coerced, schema);
      for (const v of schemaViolations) {
        violations.push(
          violation(parameter, v.path.replace(/^\$/, basePath), v.keyword, v.message),
        );
      }
      if (schemaViolations.length === 0) values[parameter.in][parameter.name] = coerced;
      continue;
    }

    if (rawValues.length > 1) {
      violations.push(
        violation(
          parameter,
          basePath,
          "multipleValues",
          `${parameter.in} parameter "${parameter.name}" was presented ${rawValues.length} times; declare an array schema to accept repeats`,
        ),
      );
      continue;
    }
    const result = coerceScalar(rawValues[0]!, schema.type as string);
    if (!result.ok) {
      violations.push(
        violation(
          parameter,
          basePath,
          "type",
          `expected ${schema.type}, got ${JSON.stringify(rawValues[0])}`,
        ),
      );
      continue;
    }
    const schemaViolations = validateAgainstSchema(result.value, schema);
    for (const v of schemaViolations) {
      violations.push(violation(parameter, basePath, v.keyword, v.message));
    }
    if (schemaViolations.length === 0) values[parameter.in][parameter.name] = result.value;
  }

  return { values, violations };
}
