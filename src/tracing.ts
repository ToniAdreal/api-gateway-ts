import { randomBytes } from "node:crypto";

/**
 * W3C Trace Context propagation (https://www.w3.org/TR/trace-context/),
 * the subset a gateway can honestly implement:
 *
 * - Inbound `traceparent` is parsed and validated strictly (version,
 *   32-hex non-zero trace id, 16-hex non-zero parent id, 2-hex flags).
 *   A malformed header never rejects the request: it is downgraded to
 *   a fresh trace and counted, because a broken tracing header must
 *   not become an availability problem.
 * - With no header, the gateway starts a new trace. Either way it
 *   mints its own span id, forwards `traceparent` to the upstream
 *   with that child span id (same trace id, sampled flag preserved),
 *   and answers with the same value so callers can correlate.
 * - `tracestate` is forwarded untouched; the gateway adds no vendor
 *   entries of its own.
 *
 * Honest boundary: this is context propagation only. The gateway
 * creates no span records, collects no timings, and exports nothing
 * to a tracing backend — it is not an OpenTelemetry SDK. What it
 * guarantees is that one trace id survives the gateway hop and lands
 * on the usage log, error bodies, and the upstream call, so logs on
 * both sides can be joined.
 */

export interface TracingConfig {
  /** Default true. `false` restores pre-tracing behavior exactly. */
  enabled?: boolean;
  /**
   * Add `error.traceId` to gateway error bodies so a caller can quote
   * it in a bug report. Default true.
   */
  includeTraceIdInErrors?: boolean;
  /**
   * Sampled flag for traces the gateway itself starts. Propagated
   * traces always keep the caller's flag. Default true (`01`).
   */
  defaultSampled?: boolean;
}

export interface ResolvedTracingPolicy {
  enabled: boolean;
  includeTraceIdInErrors: boolean;
  defaultSampled: boolean;
}

export class TracingConfigError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "TracingConfigError";
  }
}

const KNOWN_KEYS = new Set(["enabled", "includeTraceIdInErrors", "defaultSampled"]);

export function resolveTracingPolicy(
  config: TracingConfig | undefined,
  where = "tracing",
): ResolvedTracingPolicy {
  if (config === undefined) {
    return { enabled: true, includeTraceIdInErrors: true, defaultSampled: true };
  }
  if (typeof config !== "object" || config === null || Array.isArray(config)) {
    throw new TracingConfigError(`${where}: tracing must be an object`);
  }
  for (const key of Object.keys(config)) {
    if (!KNOWN_KEYS.has(key)) {
      throw new TracingConfigError(`${where}: unknown tracing option "${key}"`);
    }
  }
  for (const key of KNOWN_KEYS) {
    const value = config[key as keyof TracingConfig];
    if (value !== undefined && typeof value !== "boolean") {
      throw new TracingConfigError(`${where}: ${key} must be a boolean`);
    }
  }
  return {
    enabled: config.enabled ?? true,
    includeTraceIdInErrors: config.includeTraceIdInErrors ?? true,
    defaultSampled: config.defaultSampled ?? true,
  };
}

/** A validated inbound `traceparent` header. */
export interface ParsedTraceparent {
  version: string;
  traceId: string;
  parentId: string;
  /** Raw flags byte as two lowercase hex chars. */
  flags: string;
  sampled: boolean;
}

const HEX = /^[0-9a-f]+$/;

/**
 * Strict W3C validation. Returns `undefined` for anything malformed:
 * version `ff` (forbidden), version `00` with extra fields, non-hex
 * or wrong-length ids, all-zero ids, or uppercase hex (the spec
 * mandates lowercase; accepting uppercase would fork the trace id
 * space between strict and lenient hops). Future versions (>00) may
 * carry extra `-`-separated fields, which are ignored.
 */
export function parseTraceparent(
  value: string | undefined,
): ParsedTraceparent | undefined {
  if (value === undefined) return undefined;
  const parts = value.trim().split("-");
  if (parts.length < 4) return undefined;
  const [version, traceId, parentId, flags] = parts as [
    string,
    string,
    string,
    string,
  ];
  if (!/^[0-9a-f]{2}$/.test(version) || version === "ff") return undefined;
  if (version === "00" && parts.length !== 4) return undefined;
  if (traceId.length !== 32 || !HEX.test(traceId) || /^0+$/.test(traceId)) {
    return undefined;
  }
  if (parentId.length !== 16 || !HEX.test(parentId) || /^0+$/.test(parentId)) {
    return undefined;
  }
  if (!/^[0-9a-f]{2}$/.test(flags)) return undefined;
  return {
    version,
    traceId,
    parentId,
    flags,
    sampled: (parseInt(flags, 16) & 0x01) === 0x01,
  };
}

function randomHex(bytes: number): string {
  // All-zero ids are invalid; re-roll the (astronomically unlikely) hit.
  for (;;) {
    const hex = randomBytes(bytes).toString("hex");
    if (!/^0+$/.test(hex)) return hex;
  }
}

export function newTraceId(): string {
  return randomHex(16);
}

export function newSpanId(): string {
  return randomHex(8);
}

export type TraceSource = "propagated" | "generated" | "invalid-downgraded";

/** The trace context of one gateway request. */
export interface TraceContext {
  traceId: string;
  /** The caller's span id, when a valid header was propagated. */
  parentSpanId?: string;
  /** This gateway hop's own span id, forwarded upstream. */
  spanId: string;
  sampled: boolean;
  source: TraceSource;
}

/**
 * Resolve the request's trace context from its `traceparent` header:
 * propagate a valid header (child span minted here), start a new
 * trace when absent, and downgrade a malformed header to a new trace
 * instead of rejecting the request.
 */
export function resolveTraceContext(
  headerValue: string | undefined,
  policy: ResolvedTracingPolicy,
): TraceContext {
  const spanId = newSpanId();
  if (headerValue === undefined || headerValue.trim() === "") {
    return {
      traceId: newTraceId(),
      spanId,
      sampled: policy.defaultSampled,
      source: "generated",
    };
  }
  const parsed = parseTraceparent(headerValue);
  if (parsed === undefined) {
    return {
      traceId: newTraceId(),
      spanId,
      sampled: policy.defaultSampled,
      source: "invalid-downgraded",
    };
  }
  return {
    traceId: parsed.traceId,
    parentSpanId: parsed.parentId,
    spanId,
    sampled: parsed.sampled,
    source: "propagated",
  };
}

/** The `traceparent` value forwarded upstream and echoed to the caller. */
export function formatTraceparent(ctx: TraceContext): string {
  return `00-${ctx.traceId}-${ctx.spanId}-${ctx.sampled ? "01" : "00"}`;
}

/** Operator counters for trace-context handling. */
export interface TracingStats {
  enabled: boolean;
  /** Requests that carried a valid header and kept its trace id. */
  propagated: number;
  /** Requests with no header; the gateway started the trace. */
  generated: number;
  /** Malformed headers downgraded to a fresh trace (never rejected). */
  invalidDowngraded: number;
}
