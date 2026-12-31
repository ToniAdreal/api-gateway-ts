/**
 * mTLS client-certificate authentication: certificate identity as a
 * third credential track beside API keys and JWT bearer tokens.
 *
 * Honest boundary: this module never parses X.509 or validates a
 * certificate chain. Chain building, signature checks, and proof of
 * private-key possession belong to the TLS terminator (the load
 * balancer, reverse proxy, or `node:tls` server that completed the
 * handshake). What reaches the gateway is the terminator's *verified*
 * certificate metadata, supplied by the transport adapter on
 * `GatewayRequest.clientCertificate` — never read from a header, so a
 * client cannot spoof an identity by sending one. The gateway's job
 * is the authorization decision on top of that metadata:
 *
 * - Bindings map a certificate (by SHA-256 fingerprint, or by one
 *   subject-alt-name value) to a tenant, a scope set, and a stable
 *   principal id, so metering, rate-limit buckets, bans, quotas, and
 *   fair-queue tenant identity key on the certificate caller exactly
 *   as they key on API-key and JWT callers.
 * - Lifecycle guards fail closed with named codes: malformed metadata
 *   (`CERT_MALFORMED`), an issuer outside the allowlist
 *   (`CERT_UNTRUSTED_ISSUER`), a fingerprint on the revocation
 *   snapshot (`CERT_REVOKED`), a revocation snapshot too old to trust
 *   (`CERT_REVOCATION_STALE`), not-yet-valid and expired certificates
 *   (`CERT_NOT_YET_VALID` / `CERT_EXPIRED`), and a verified
 *   certificate with no binding (`CERT_UNBOUND` — authenticated by
 *   the terminator, authorized for nothing here).
 * - A certificate inside its expiry-warning window still
 *   authenticates, but the response carries
 *   `x-client-certificate-expiring` / `x-client-certificate-not-after`
 *   headers so the caller learns to rotate before the hard cutoff.
 *
 * Fingerprints are normalized (colons and case stripped) so the
 * OpenSSL colon form and the bare hex form bind identically.
 */

export interface ClientCertificateMetadata {
  /** Subject DN as the terminator reports it, e.g. "CN=partner-a". */
  subject: string;
  /** Subject-alt-name values (DNS names, URIs, emails), if any. */
  subjectAltNames?: string[];
  /** SHA-256 fingerprint, bare hex or colon-separated, any case. */
  fingerprint256: string;
  /** Issuer DN as the terminator reports it. */
  issuer: string;
  /** Serial number as reported (hex or decimal string), if known. */
  serialNumber?: string;
  /** Validity start, epoch milliseconds. */
  notBefore: number;
  /** Validity end, epoch milliseconds. The certificate is expired at this instant. */
  notAfter: number;
}

export interface MtlsBinding {
  /**
   * Bind exactly one certificate by fingerprint. Mutually exclusive
   * with `subjectAltName`.
   */
  fingerprint256?: string;
  /**
   * Bind any certificate carrying this subject-alt-name value
   * (matched case-insensitively, as DNS SANs are). Mutually
   * exclusive with `fingerprint256`. Prefer fingerprint bindings for
   * high-value partners: a SAN binding survives re-issuance, which is
   * convenient and exactly why it is weaker.
   */
  subjectAltName?: string;
  /**
   * Stable metering principal. Defaults to `mtls:<san>` for SAN
   * bindings and `mtls:fp:<first 16 hex>` for fingerprint bindings.
   */
  principalId?: string;
  /** Human label for usage reporting. Defaults to the principal id. */
  label?: string;
  /** Tenant this certificate bills against. Defaults to `default`. */
  tenantId?: string;
  /** Scopes this certificate carries for `requiredScopes` gates. */
  scopes?: string[];
}

export interface MtlsConfig {
  /** Certificate-to-identity bindings. At least one is required. */
  bindings: MtlsBinding[];
  /**
   * Issuer DN allowlist. When set, a certificate whose issuer is not
   * listed is `CERT_UNTRUSTED_ISSUER` even if it matches a binding —
   * defense in depth behind the terminator's own chain validation.
   */
  allowedIssuers?: string[];
  /** Revoked certificate fingerprints (the revocation snapshot). */
  revokedFingerprints?: string[];
  /**
   * When the revocation snapshot was taken, epoch milliseconds.
   * Required when `maxRevocationSnapshotAgeMs` is set.
   */
  revocationSnapshotAt?: number;
  /**
   * Oldest revocation snapshot the gateway will trust. A snapshot
   * older than this fails every certificate closed with
   * `CERT_REVOCATION_STALE` (503) rather than silently trusting
   * revocation data that may no longer list a compromised cert.
   */
  maxRevocationSnapshotAgeMs?: number;
  /**
   * Warn on responses when the certificate expires within this
   * window. Default 14 days; `0` disables the warning headers.
   */
  expiryWarningMs?: number;
  /**
   * Clock-skew allowance applied to both validity bounds.
   * Default 0: the terminator already judged the handshake, so the
   * gateway applies the stated window exactly unless told otherwise.
   */
  clockSkewMs?: number;
}

export interface ResolvedMtlsBinding {
  fingerprint256: string | undefined;
  subjectAltName: string | undefined;
  principalId: string;
  label: string;
  tenantId: string;
  scopes: string[];
}

export interface ResolvedMtlsConfig {
  bindings: ResolvedMtlsBinding[];
  allowedIssuers: string[] | undefined;
  revokedFingerprints: ReadonlySet<string>;
  revocationSnapshotAt: number | undefined;
  maxRevocationSnapshotAgeMs: number | undefined;
  expiryWarningMs: number;
  clockSkewMs: number;
}

export interface MtlsIdentity {
  principalId: string;
  label: string;
  tenantId: string;
  scopes: string[];
  subject: string;
  subjectAltNames: string[];
  /** Normalized fingerprint: lowercase bare hex. */
  fingerprint256: string;
  issuer: string;
  serialNumber: string | undefined;
  notBefore: number;
  notAfter: number;
  /** Milliseconds until expiry at authentication time (positive). */
  expiresInMs: number;
  /** True when inside the expiry-warning window. */
  expiringSoon: boolean;
  /** Which binding selector matched. */
  matchedBy: "fingerprint" | "subject-alt-name";
}

export type MtlsErrorCode =
  | "CERT_MALFORMED"
  | "CERT_UNTRUSTED_ISSUER"
  | "CERT_REVOKED"
  | "CERT_REVOCATION_STALE"
  | "CERT_NOT_YET_VALID"
  | "CERT_EXPIRED"
  | "CERT_UNBOUND";

export class MtlsConfigError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "MtlsConfigError";
  }
}

export class MtlsAuthError extends Error {
  readonly code: MtlsErrorCode;
  readonly httpStatus: number;
  constructor(code: MtlsErrorCode, httpStatus: number, message: string) {
    super(message);
    this.name = "MtlsAuthError";
    this.code = code;
    this.httpStatus = httpStatus;
  }
}

export const DEFAULT_CERT_EXPIRY_WARNING_MS = 14 * 86_400_000;

const FINGERPRINT_HEX = /^[0-9a-f]{64}$/;

/**
 * Normalize a SHA-256 fingerprint to lowercase bare hex, or return
 * `undefined` when the value is not 32 bytes of hex in either the
 * bare or colon-separated form.
 */
export function normalizeFingerprint256(value: unknown): string | undefined {
  if (typeof value !== "string") return undefined;
  const bare = value.replace(/:/g, "").toLowerCase();
  return FINGERPRINT_HEX.test(bare) ? bare : undefined;
}

function isNonEmptyString(value: unknown): value is string {
  return typeof value === "string" && value.trim().length > 0;
}

function resolveBinding(raw: MtlsBinding, index: number): ResolvedMtlsBinding {
  const where = `mtls.bindings[${index}]`;
  if (raw === null || typeof raw !== "object") {
    throw new MtlsConfigError(`${where} must be an object`);
  }
  const hasFingerprint = raw.fingerprint256 !== undefined;
  const hasSan = raw.subjectAltName !== undefined;
  if (hasFingerprint === hasSan) {
    throw new MtlsConfigError(
      `${where} must set exactly one of fingerprint256 or subjectAltName`,
    );
  }
  let fingerprint256: string | undefined;
  let subjectAltName: string | undefined;
  if (hasFingerprint) {
    fingerprint256 = normalizeFingerprint256(raw.fingerprint256);
    if (fingerprint256 === undefined) {
      throw new MtlsConfigError(
        `${where}.fingerprint256 must be a SHA-256 fingerprint (64 hex chars, colons allowed)`,
      );
    }
  } else {
    if (!isNonEmptyString(raw.subjectAltName)) {
      throw new MtlsConfigError(`${where}.subjectAltName must be a non-empty string`);
    }
    subjectAltName = raw.subjectAltName.trim();
  }
  if (raw.principalId !== undefined && !isNonEmptyString(raw.principalId)) {
    throw new MtlsConfigError(`${where}.principalId must be a non-empty string`);
  }
  if (raw.label !== undefined && !isNonEmptyString(raw.label)) {
    throw new MtlsConfigError(`${where}.label must be a non-empty string`);
  }
  if (raw.tenantId !== undefined && !isNonEmptyString(raw.tenantId)) {
    throw new MtlsConfigError(`${where}.tenantId must be a non-empty string`);
  }
  let scopes: string[] = [];
  if (raw.scopes !== undefined) {
    if (
      !Array.isArray(raw.scopes) ||
      raw.scopes.some((s) => !isNonEmptyString(s))
    ) {
      throw new MtlsConfigError(
        `${where}.scopes must be an array of non-empty strings`,
      );
    }
    scopes = [...new Set(raw.scopes.map((s) => s.trim()))];
  }
  const principalId =
    raw.principalId?.trim() ??
    (subjectAltName !== undefined
      ? `mtls:${subjectAltName.toLowerCase()}`
      : `mtls:fp:${fingerprint256!.slice(0, 16)}`);
  return {
    fingerprint256,
    subjectAltName,
    principalId,
    label: raw.label?.trim() ?? principalId,
    tenantId: raw.tenantId?.trim() ?? "default",
    scopes,
  };
}

export function resolveMtlsConfig(config: MtlsConfig): ResolvedMtlsConfig {
  if (config === null || typeof config !== "object") {
    throw new MtlsConfigError("mtls config must be an object");
  }
  if (!Array.isArray(config.bindings) || config.bindings.length === 0) {
    throw new MtlsConfigError("mtls.bindings must be a non-empty array");
  }
  const bindings = config.bindings.map(resolveBinding);
  const seenSelectors = new Set<string>();
  const seenPrincipals = new Set<string>();
  for (const binding of bindings) {
    const selector =
      binding.fingerprint256 !== undefined
        ? `fp:${binding.fingerprint256}`
        : `san:${binding.subjectAltName!.toLowerCase()}`;
    if (seenSelectors.has(selector)) {
      throw new MtlsConfigError(`duplicate mtls binding selector: ${selector}`);
    }
    seenSelectors.add(selector);
    if (seenPrincipals.has(binding.principalId)) {
      throw new MtlsConfigError(
        `duplicate mtls principalId: ${binding.principalId} (two bindings metering as one principal would merge their usage, buckets, and bans)`,
      );
    }
    seenPrincipals.add(binding.principalId);
  }

  let allowedIssuers: string[] | undefined;
  if (config.allowedIssuers !== undefined) {
    if (
      !Array.isArray(config.allowedIssuers) ||
      config.allowedIssuers.length === 0 ||
      config.allowedIssuers.some((i) => !isNonEmptyString(i))
    ) {
      throw new MtlsConfigError(
        "mtls.allowedIssuers must be a non-empty array of non-empty strings when set",
      );
    }
    allowedIssuers = [...new Set(config.allowedIssuers.map((i) => i.trim()))];
  }

  const revokedFingerprints = new Set<string>();
  if (config.revokedFingerprints !== undefined) {
    if (!Array.isArray(config.revokedFingerprints)) {
      throw new MtlsConfigError("mtls.revokedFingerprints must be an array");
    }
    for (const entry of config.revokedFingerprints) {
      const normalized = normalizeFingerprint256(entry);
      if (normalized === undefined) {
        throw new MtlsConfigError(
          "mtls.revokedFingerprints entries must be SHA-256 fingerprints (64 hex chars, colons allowed)",
        );
      }
      revokedFingerprints.add(normalized);
    }
  }
  if (
    config.revocationSnapshotAt !== undefined &&
    (typeof config.revocationSnapshotAt !== "number" ||
      !Number.isFinite(config.revocationSnapshotAt))
  ) {
    throw new MtlsConfigError(
      "mtls.revocationSnapshotAt must be a finite epoch-ms number",
    );
  }
  if (config.maxRevocationSnapshotAgeMs !== undefined) {
    if (
      typeof config.maxRevocationSnapshotAgeMs !== "number" ||
      !Number.isFinite(config.maxRevocationSnapshotAgeMs) ||
      config.maxRevocationSnapshotAgeMs <= 0
    ) {
      throw new MtlsConfigError(
        "mtls.maxRevocationSnapshotAgeMs must be a positive finite number",
      );
    }
    if (config.revocationSnapshotAt === undefined) {
      throw new MtlsConfigError(
        "mtls.maxRevocationSnapshotAgeMs needs mtls.revocationSnapshotAt (an undated snapshot cannot be judged fresh)",
      );
    }
  }
  const expiryWarningMs = config.expiryWarningMs ?? DEFAULT_CERT_EXPIRY_WARNING_MS;
  if (
    typeof expiryWarningMs !== "number" ||
    !Number.isFinite(expiryWarningMs) ||
    expiryWarningMs < 0
  ) {
    throw new MtlsConfigError("mtls.expiryWarningMs must be a finite number >= 0");
  }
  const clockSkewMs = config.clockSkewMs ?? 0;
  if (
    typeof clockSkewMs !== "number" ||
    !Number.isFinite(clockSkewMs) ||
    clockSkewMs < 0
  ) {
    throw new MtlsConfigError("mtls.clockSkewMs must be a finite number >= 0");
  }
  return {
    bindings,
    allowedIssuers,
    revokedFingerprints,
    revocationSnapshotAt: config.revocationSnapshotAt,
    maxRevocationSnapshotAgeMs: config.maxRevocationSnapshotAgeMs,
    expiryWarningMs,
    clockSkewMs,
  };
}

function malformed(detail: string): MtlsAuthError {
  return new MtlsAuthError(
    "CERT_MALFORMED",
    401,
    `client certificate metadata is malformed: ${detail}`,
  );
}

/**
 * Judge terminator-verified certificate metadata against the resolved
 * config. Returns the bound identity, or throws `MtlsAuthError` with a
 * named code. Check order is deliberate: shape first (nothing else
 * can be judged on garbage), then issuer, revocation freshness,
 * revocation, validity window, and only then binding — so an expired
 * or revoked certificate is named as such even when it also has no
 * binding, which is the signal an operator needs.
 */
export function authenticateClientCertificate(
  metadata: ClientCertificateMetadata,
  config: ResolvedMtlsConfig,
  nowMs: number,
): MtlsIdentity {
  if (metadata === null || typeof metadata !== "object") {
    throw malformed("not an object");
  }
  if (!isNonEmptyString(metadata.subject)) {
    throw malformed("subject must be a non-empty string");
  }
  if (!isNonEmptyString(metadata.issuer)) {
    throw malformed("issuer must be a non-empty string");
  }
  const fingerprint256 = normalizeFingerprint256(metadata.fingerprint256);
  if (fingerprint256 === undefined) {
    throw malformed("fingerprint256 must be a SHA-256 fingerprint");
  }
  if (
    typeof metadata.notBefore !== "number" ||
    !Number.isFinite(metadata.notBefore) ||
    typeof metadata.notAfter !== "number" ||
    !Number.isFinite(metadata.notAfter)
  ) {
    throw malformed("notBefore/notAfter must be finite epoch-ms numbers");
  }
  if (metadata.notAfter <= metadata.notBefore) {
    throw malformed("notAfter must be after notBefore");
  }
  let subjectAltNames: string[] = [];
  if (metadata.subjectAltNames !== undefined) {
    if (
      !Array.isArray(metadata.subjectAltNames) ||
      metadata.subjectAltNames.some((s) => !isNonEmptyString(s))
    ) {
      throw malformed("subjectAltNames must be an array of non-empty strings");
    }
    subjectAltNames = metadata.subjectAltNames.map((s) => s.trim());
  }
  if (
    metadata.serialNumber !== undefined &&
    !isNonEmptyString(metadata.serialNumber)
  ) {
    throw malformed("serialNumber must be a non-empty string when present");
  }
  const subject = metadata.subject.trim();
  const issuer = metadata.issuer.trim();

  if (
    config.allowedIssuers !== undefined &&
    !config.allowedIssuers.includes(issuer)
  ) {
    throw new MtlsAuthError(
      "CERT_UNTRUSTED_ISSUER",
      401,
      `client certificate issuer "${issuer}" is not in the allowlist`,
    );
  }
  if (
    config.maxRevocationSnapshotAgeMs !== undefined &&
    config.revocationSnapshotAt !== undefined &&
    nowMs - config.revocationSnapshotAt > config.maxRevocationSnapshotAgeMs
  ) {
    throw new MtlsAuthError(
      "CERT_REVOCATION_STALE",
      503,
      "revocation snapshot is too old to trust; refusing certificate authentication until it is refreshed",
    );
  }
  if (config.revokedFingerprints.has(fingerprint256)) {
    throw new MtlsAuthError(
      "CERT_REVOKED",
      401,
      "client certificate has been revoked",
    );
  }
  if (nowMs + config.clockSkewMs < metadata.notBefore) {
    throw new MtlsAuthError(
      "CERT_NOT_YET_VALID",
      401,
      `client certificate is not valid before ${new Date(metadata.notBefore).toISOString()}`,
    );
  }
  if (nowMs - config.clockSkewMs >= metadata.notAfter) {
    throw new MtlsAuthError(
      "CERT_EXPIRED",
      401,
      `client certificate expired at ${new Date(metadata.notAfter).toISOString()}`,
    );
  }

  const sanLower = new Set(subjectAltNames.map((s) => s.toLowerCase()));
  // A fingerprint binding is the stronger claim (one exact cert), so
  // it wins over a SAN binding when both match.
  let binding = config.bindings.find((b) => b.fingerprint256 === fingerprint256);
  let matchedBy: MtlsIdentity["matchedBy"] = "fingerprint";
  if (binding === undefined) {
    binding = config.bindings.find(
      (b) =>
        b.subjectAltName !== undefined &&
        sanLower.has(b.subjectAltName.toLowerCase()),
    );
    matchedBy = "subject-alt-name";
  }
  if (binding === undefined) {
    throw new MtlsAuthError(
      "CERT_UNBOUND",
      403,
      "client certificate is verified but not bound to any gateway identity",
    );
  }
  const expiresInMs = metadata.notAfter - nowMs;
  return {
    principalId: binding.principalId,
    label: binding.label,
    tenantId: binding.tenantId,
    scopes: [...binding.scopes],
    subject,
    subjectAltNames,
    fingerprint256,
    issuer,
    serialNumber: metadata.serialNumber?.trim(),
    notBefore: metadata.notBefore,
    notAfter: metadata.notAfter,
    expiresInMs,
    expiringSoon:
      config.expiryWarningMs > 0 && expiresInMs <= config.expiryWarningMs,
    matchedBy,
  };
}

/** Expiry-warning response headers for an expiring certificate. */
export function certificateExpiryHeaders(
  identity: MtlsIdentity,
): Record<string, string> {
  if (!identity.expiringSoon) return {};
  return {
    "x-client-certificate-expiring": "true",
    "x-client-certificate-not-after": new Date(identity.notAfter).toISOString(),
    "x-client-certificate-expires-in-ms": String(Math.max(0, identity.expiresInMs)),
  };
}

export interface MtlsStats {
  enabled: boolean;
  bindings: number;
  revokedFingerprints: number;
  /** Age of the revocation snapshot at stats time; null when undated. */
  revocationSnapshotAgeMs: number | null;
  authenticated: number;
  /** Rejections by named code (only codes that occurred). */
  rejections: Record<string, number>;
  expiryWarnings: number;
  mixedMethodRejections: number;
}
