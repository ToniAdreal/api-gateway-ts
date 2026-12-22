import {
  constants,
  createHmac,
  createPublicKey,
  timingSafeEqual,
  verify as cryptoVerify,
  type KeyObject,
} from "node:crypto";

/**
 * JWT bearer authentication (RFC 7519) with JWKS key selection (RFC 7517).
 *
 * Real developer platforms run two auth tracks: API keys for server-side
 * integrations, and OAuth 2.0 JWT bearer tokens for user-context
 * requests. This module is the verifier half of the second track:
 *
 * - Algorithms: `HS256` (shared secret) and `RS256` (RSA PKCS#1 v1.5
 *   with SHA-256). Everything else — including `none` — is rejected by
 *   name before any key material is touched.
 * - Keys come from an injected JWKS document (`oct` keys verify HS256,
 *   `RSA` keys verify RS256) and/or operator-supplied HS256 secrets.
 *   The token's `kid` selects the key; an unknown `kid` fails closed.
 *   A token without `kid` verifies only when exactly one key of its
 *   algorithm's kind is configured (or a kid-less default secret), so
 *   key rotation never makes selection ambiguous.
 * - Algorithm confusion is rejected structurally: a key's kind is fixed
 *   at configuration time, so an `HS256` token naming an RSA key's
 *   `kid` (the classic "sign with the public key bytes" attack) is
 *   refused as `JWT_ALG_NOT_ALLOWED` instead of being HMAC-checked.
 * - Claims are only read after the signature verifies: `exp` (required
 *   by default), `nbf`, `iss`, and `aud` are validated against the
 *   injectable clock with a configurable tolerance; the scope claim
 *   (`scope` by default, space-delimited or string array) and tenant
 *   claim (`tenant_id` by default) are extracted for the gateway's
 *   per-route scope gate and tenant-quota attribution.
 *
 * Honest boundary: the JWKS document is injected at construction —
 * there is no OIDC discovery, no remote JWKS fetching or refresh, and
 * no revocation list. Rotating keys means constructing a new gateway
 * (or a new verifier) with the new document; tokens are trusted until
 * they expire, which is why `exp` is required by default.
 */

export type JwtAlgorithm = "HS256" | "RS256";

/** One JSON Web Key (RFC 7517). Only `oct` and `RSA` keys are supported. */
export interface Jwk {
  /** Key type: `"oct"` (HS256 shared secret) or `"RSA"` (RS256 public key). */
  kty: string;
  /** Key id the token header's `kid` selects by. */
  kid?: string;
  /** Intended use; when present it must be `"sig"`. */
  use?: string;
  /** Intended algorithm; when present it must match the key type. */
  alg?: string;
  /** `oct`: base64url-encoded shared secret (at least 32 bytes). */
  k?: string;
  /** `RSA`: base64url-encoded modulus (at least 2048 bits). */
  n?: string;
  /** `RSA`: base64url-encoded public exponent. */
  e?: string;
}

/** A JSON Web Key Set document, as an identity provider publishes it. */
export interface JwksDocument {
  keys: Jwk[];
}

export interface JwtConfig {
  /**
   * HS256 shared secrets: a single secret string (the kid-less default,
   * used for tokens without `kid`), or a `kid -> secret` map for key
   * rotation. Secrets must be at least 32 bytes (RFC 7518 §3.2 asks
   * for a key at least as long as the hash output).
   */
  secrets?: string | Record<string, string>;
  /**
   * Injected JWKS document. `oct` keys verify HS256, `RSA` keys verify
   * RS256; each key needs a `kid` unless it is the only key of its
   * kind. The document is validated and imported once, at
   * construction — no network fetch ever happens per request.
   */
  jwks?: JwksDocument;
  /** Allowed `iss` values. Omit to accept any issuer. */
  issuer?: string | string[];
  /** Allowed `aud` values; the token's audience must intersect. Omit to accept any. */
  audience?: string | string[];
  /**
   * Clock-skew tolerance in seconds applied to `exp`/`nbf` (default 0).
   * A token is expired once `now >= exp + tolerance` and not yet valid
   * while `now + tolerance < nbf`.
   */
  clockToleranceSec?: number;
  /**
   * Require an `exp` claim (default true). Turning this off accepts
   * non-expiring tokens, which then cannot be revoked by time at all.
   */
  requireExp?: boolean;
  /**
   * Claim carrying the granted scopes (default `"scope"`): a
   * space-delimited string (OAuth 2.0) or an array of strings (the
   * `scp` shape some providers emit — set this to `"scp"` for them).
   */
  scopeClaim?: string;
  /**
   * Claim carrying the caller's tenant id (default `"tenant_id"`).
   * When present it must name a declared tenant; absent means the
   * gateway's `default` tenant.
   */
  tenantClaim?: string;
}

/** The verified identity a JWT bearer token establishes. */
export interface JwtIdentity {
  /** `sub` claim, when present. The gateway requires it for metering. */
  subject: string | undefined;
  /** Tenant claim value, when present. */
  tenantId: string | undefined;
  /** Granted scopes parsed from the scope claim (empty when absent). */
  scopes: string[];
  /** The full verified claim set. */
  claims: Record<string, unknown>;
  /** `kid` that selected the verification key, when the token carried one. */
  kid: string | undefined;
  algorithm: JwtAlgorithm;
}

export type JwtErrorCode =
  | "JWT_MALFORMED"
  | "JWT_ALG_NOT_ALLOWED"
  | "JWT_UNKNOWN_KID"
  | "JWT_BAD_SIGNATURE"
  | "JWT_EXPIRED"
  | "JWT_NOT_YET_VALID"
  | "JWT_ISSUER_MISMATCH"
  | "JWT_AUDIENCE_MISMATCH";

/** A presented token failed verification. `code` is safe to return to clients. */
export class JwtVerificationError extends Error {
  readonly code: JwtErrorCode;
  constructor(code: JwtErrorCode, message: string) {
    super(message);
    this.name = "JwtVerificationError";
    this.code = code;
  }
}

/** The JWT configuration itself is invalid; thrown at construction time. */
export class JwtConfigError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "JwtConfigError";
  }
}

type ResolvedKey =
  | { kind: "oct"; secret: Buffer }
  | { kind: "rsa"; publicKey: KeyObject };

export interface ResolvedJwtConfig {
  /** Keys addressable by `kid`; a key's kind is fixed here, never by the token. */
  keysByKid: ReadonlyMap<string, ResolvedKey>;
  /** Kid-less HS256 secret from `secrets: "<string>"`, when configured. */
  defaultSecret: Buffer | undefined;
  /** The single kid-less key of each kind, when exactly one exists. */
  soleOctKey: Buffer | undefined;
  soleRsaKey: KeyObject | undefined;
  issuers: ReadonlySet<string> | undefined;
  audiences: ReadonlySet<string> | undefined;
  clockToleranceSec: number;
  requireExp: boolean;
  scopeClaim: string;
  tenantClaim: string;
}

const MIN_SECRET_BYTES = 32;
const MIN_RSA_MODULUS_BITS = 2048;
const BASE64URL_PATTERN = /^[A-Za-z0-9_-]+$/;

function decodeBase64Url(segment: string, what: string): Buffer {
  if (!BASE64URL_PATTERN.test(segment)) {
    throw new JwtVerificationError(
      "JWT_MALFORMED",
      `${what} is not valid base64url`,
    );
  }
  return Buffer.from(segment, "base64url");
}

function decodeJsonObject(segment: string, what: string): Record<string, unknown> {
  const raw = decodeBase64Url(segment, what).toString("utf8");
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    throw new JwtVerificationError("JWT_MALFORMED", `${what} is not valid JSON`);
  }
  if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
    throw new JwtVerificationError("JWT_MALFORMED", `${what} must be a JSON object`);
  }
  return parsed as Record<string, unknown>;
}

function resolveStringSet(
  value: string | string[] | undefined,
  where: string,
): ReadonlySet<string> | undefined {
  if (value === undefined) return undefined;
  const list = typeof value === "string" ? [value] : value;
  if (
    !Array.isArray(list) ||
    list.length === 0 ||
    list.some((v) => typeof v !== "string" || v.length === 0)
  ) {
    throw new JwtConfigError(
      `${where} must be a non-empty string or a non-empty array of non-empty strings`,
    );
  }
  return new Set(list);
}

function assertSecretStrength(secret: Buffer, where: string): void {
  if (secret.length < MIN_SECRET_BYTES) {
    throw new JwtConfigError(
      `${where}: HS256 secret must be at least ${MIN_SECRET_BYTES} bytes (got ${secret.length})`,
    );
  }
}

/**
 * Validate a `JwtConfig` and import its keys once. Throws
 * `JwtConfigError` on any malformed key material, duplicate `kid`,
 * unsupported key type, or weak key — configuration mistakes fail at
 * startup, not on the first request.
 */
export function resolveJwtConfig(config: JwtConfig): ResolvedJwtConfig {
  if (typeof config !== "object" || config === null) {
    throw new JwtConfigError("jwt config must be an object");
  }
  const keysByKid = new Map<string, ResolvedKey>();
  let defaultSecret: Buffer | undefined;
  const kidlessOct: Buffer[] = [];
  const kidlessRsa: KeyObject[] = [];

  const addKey = (kid: string | undefined, key: ResolvedKey, where: string): void => {
    if (kid === undefined) {
      if (key.kind === "oct") kidlessOct.push(key.secret);
      else kidlessRsa.push(key.publicKey);
      return;
    }
    if (typeof kid !== "string" || kid.length === 0) {
      throw new JwtConfigError(`${where}: kid must be a non-empty string`);
    }
    if (keysByKid.has(kid)) {
      throw new JwtConfigError(`${where}: duplicate kid "${kid}"`);
    }
    keysByKid.set(kid, key);
  };

  if (config.secrets !== undefined) {
    if (typeof config.secrets === "string") {
      defaultSecret = Buffer.from(config.secrets, "utf8");
      assertSecretStrength(defaultSecret, "jwt.secrets");
    } else if (typeof config.secrets === "object" && config.secrets !== null) {
      const entries = Object.entries(config.secrets);
      if (entries.length === 0) {
        throw new JwtConfigError("jwt.secrets map must not be empty");
      }
      for (const [kid, secret] of entries) {
        if (typeof secret !== "string") {
          throw new JwtConfigError(`jwt.secrets["${kid}"] must be a string`);
        }
        const bytes = Buffer.from(secret, "utf8");
        assertSecretStrength(bytes, `jwt.secrets["${kid}"]`);
        addKey(kid, { kind: "oct", secret: bytes }, "jwt.secrets");
      }
    } else {
      throw new JwtConfigError("jwt.secrets must be a string or a kid -> secret map");
    }
  }

  if (config.jwks !== undefined) {
    const jwks = config.jwks;
    if (
      typeof jwks !== "object" ||
      jwks === null ||
      !Array.isArray(jwks.keys) ||
      jwks.keys.length === 0
    ) {
      throw new JwtConfigError("jwt.jwks must be a document with a non-empty keys array");
    }
    jwks.keys.forEach((jwk, index) => {
      const where = `jwt.jwks.keys[${index}]`;
      if (typeof jwk !== "object" || jwk === null) {
        throw new JwtConfigError(`${where} must be a JWK object`);
      }
      if (jwk.use !== undefined && jwk.use !== "sig") {
        throw new JwtConfigError(`${where}: use "${String(jwk.use)}" is not a signing key`);
      }
      if (jwk.kty === "oct") {
        if (jwk.alg !== undefined && jwk.alg !== "HS256") {
          throw new JwtConfigError(`${where}: oct key alg must be HS256`);
        }
        if (typeof jwk.k !== "string" || !BASE64URL_PATTERN.test(jwk.k)) {
          throw new JwtConfigError(`${where}: oct key needs a base64url "k"`);
        }
        const secret = Buffer.from(jwk.k, "base64url");
        assertSecretStrength(secret, where);
        addKey(jwk.kid, { kind: "oct", secret }, where);
      } else if (jwk.kty === "RSA") {
        if (jwk.alg !== undefined && jwk.alg !== "RS256") {
          throw new JwtConfigError(`${where}: RSA key alg must be RS256`);
        }
        if (
          typeof jwk.n !== "string" ||
          !BASE64URL_PATTERN.test(jwk.n) ||
          typeof jwk.e !== "string" ||
          !BASE64URL_PATTERN.test(jwk.e)
        ) {
          throw new JwtConfigError(`${where}: RSA key needs base64url "n" and "e"`);
        }
        let publicKey: KeyObject;
        try {
          publicKey = createPublicKey({
            key: { kty: "RSA", n: jwk.n, e: jwk.e },
            format: "jwk",
          });
        } catch {
          throw new JwtConfigError(`${where}: RSA key material could not be imported`);
        }
        const modulusLength = publicKey.asymmetricKeyDetails?.modulusLength;
        if (modulusLength === undefined || modulusLength < MIN_RSA_MODULUS_BITS) {
          throw new JwtConfigError(
            `${where}: RSA modulus must be at least ${MIN_RSA_MODULUS_BITS} bits (got ${modulusLength ?? "unknown"})`,
          );
        }
        addKey(jwk.kid, { kind: "rsa", publicKey }, where);
      } else {
        throw new JwtConfigError(
          `${where}: unsupported kty "${String(jwk.kty)}" (only "oct" and "RSA")`,
        );
      }
    });
  }

  const octKeyCount =
    [...keysByKid.values()].filter((k) => k.kind === "oct").length +
    kidlessOct.length +
    (defaultSecret === undefined ? 0 : 1);
  const rsaKeyCount =
    [...keysByKid.values()].filter((k) => k.kind === "rsa").length + kidlessRsa.length;
  if (octKeyCount + rsaKeyCount === 0) {
    throw new JwtConfigError(
      "jwt config needs at least one key: set secrets and/or jwks",
    );
  }
  // Kid-less tokens select by elimination, so more than one kid-less key
  // of a kind would be ambiguous at request time — reject it here.
  if (kidlessOct.length > 1 || (kidlessOct.length === 1 && defaultSecret !== undefined)) {
    throw new JwtConfigError(
      "jwt config has multiple kid-less HS256 keys; give each key a kid",
    );
  }
  if (kidlessRsa.length > 1) {
    throw new JwtConfigError(
      "jwt config has multiple kid-less RSA keys; give each key a kid",
    );
  }

  const clockToleranceSec = config.clockToleranceSec ?? 0;
  if (
    typeof clockToleranceSec !== "number" ||
    !Number.isFinite(clockToleranceSec) ||
    clockToleranceSec < 0
  ) {
    throw new JwtConfigError("jwt.clockToleranceSec must be a finite number >= 0");
  }
  const scopeClaim = config.scopeClaim ?? "scope";
  if (typeof scopeClaim !== "string" || scopeClaim.length === 0) {
    throw new JwtConfigError("jwt.scopeClaim must be a non-empty string");
  }
  const tenantClaim = config.tenantClaim ?? "tenant_id";
  if (typeof tenantClaim !== "string" || tenantClaim.length === 0) {
    throw new JwtConfigError("jwt.tenantClaim must be a non-empty string");
  }

  return {
    keysByKid,
    defaultSecret,
    soleOctKey: kidlessOct[0],
    soleRsaKey: kidlessRsa[0],
    issuers: resolveStringSet(config.issuer, "jwt.issuer"),
    audiences: resolveStringSet(config.audience, "jwt.audience"),
    clockToleranceSec,
    requireExp: config.requireExp ?? true,
    scopeClaim,
    tenantClaim,
  };
}

function selectKey(
  resolved: ResolvedJwtConfig,
  algorithm: JwtAlgorithm,
  kid: string | undefined,
): ResolvedKey {
  const wantedKind = algorithm === "HS256" ? "oct" : "rsa";
  if (kid !== undefined) {
    const key = resolved.keysByKid.get(kid);
    if (key === undefined) {
      throw new JwtVerificationError("JWT_UNKNOWN_KID", `unknown kid "${kid}"`);
    }
    if (key.kind !== wantedKind) {
      // The token's alg disagrees with the named key's kind. This is
      // the RS256->HS256 confusion shape: never reinterpret key bytes.
      throw new JwtVerificationError(
        "JWT_ALG_NOT_ALLOWED",
        `alg ${algorithm} does not match the key type registered for kid "${kid}"`,
      );
    }
    return key;
  }
  if (algorithm === "HS256") {
    if (resolved.defaultSecret !== undefined) {
      return { kind: "oct", secret: resolved.defaultSecret };
    }
    if (resolved.soleOctKey !== undefined) {
      return { kind: "oct", secret: resolved.soleOctKey };
    }
    const octKeys = [...resolved.keysByKid.values()].filter((k) => k.kind === "oct");
    if (octKeys.length === 1) return octKeys[0]!;
  } else {
    if (resolved.soleRsaKey !== undefined) {
      return { kind: "rsa", publicKey: resolved.soleRsaKey };
    }
    const rsaKeys = [...resolved.keysByKid.values()].filter((k) => k.kind === "rsa");
    if (rsaKeys.length === 1) return rsaKeys[0]!;
  }
  throw new JwtVerificationError(
    "JWT_UNKNOWN_KID",
    `token carries no kid and no unambiguous ${algorithm} key is configured`,
  );
}

function numericClaim(
  claims: Record<string, unknown>,
  name: string,
): number | undefined {
  const value = claims[name];
  if (value === undefined) return undefined;
  if (typeof value !== "number" || !Number.isFinite(value)) {
    throw new JwtVerificationError(
      "JWT_MALFORMED",
      `claim "${name}" must be a number (seconds since epoch)`,
    );
  }
  return value;
}

function stringClaim(
  claims: Record<string, unknown>,
  name: string,
): string | undefined {
  const value = claims[name];
  if (value === undefined) return undefined;
  if (typeof value !== "string") {
    throw new JwtVerificationError(
      "JWT_MALFORMED",
      `claim "${name}" must be a string`,
    );
  }
  return value;
}

/**
 * Verify a compact-serialized JWT against a resolved config at `nowMs`
 * (milliseconds, the gateway's injectable clock). Returns the identity
 * on success; throws `JwtVerificationError` with a client-safe `code`
 * on any failure. Claims are never trusted before the signature check.
 */
export function verifyJwt(
  token: string,
  resolved: ResolvedJwtConfig,
  nowMs: number,
): JwtIdentity {
  if (typeof token !== "string") {
    throw new JwtVerificationError("JWT_MALFORMED", "token must be a string");
  }
  const segments = token.split(".");
  if (segments.length !== 3 || segments[0]!.length === 0 || segments[1]!.length === 0) {
    throw new JwtVerificationError(
      "JWT_MALFORMED",
      "token must be three base64url segments (header.payload.signature)",
    );
  }
  const header = decodeJsonObject(segments[0]!, "token header");
  const typ = header["typ"];
  if (
    typ !== undefined &&
    (typeof typ !== "string" || !["jwt", "at+jwt"].includes(typ.toLowerCase()))
  ) {
    throw new JwtVerificationError(
      "JWT_MALFORMED",
      `unsupported token typ "${String(typ)}"`,
    );
  }
  const alg = header["alg"];
  if (alg !== "HS256" && alg !== "RS256") {
    throw new JwtVerificationError(
      "JWT_ALG_NOT_ALLOWED",
      `alg "${String(alg)}" is not allowed (only HS256 and RS256)`,
    );
  }
  const kidValue = header["kid"];
  if (kidValue !== undefined && typeof kidValue !== "string") {
    throw new JwtVerificationError("JWT_MALFORMED", "header kid must be a string");
  }
  const kid = kidValue as string | undefined;
  const key = selectKey(resolved, alg, kid);

  const signingInput = `${segments[0]}.${segments[1]}`;
  const signature =
    segments[2]!.length === 0
      ? Buffer.alloc(0)
      : decodeBase64Url(segments[2]!, "token signature");
  let signatureValid: boolean;
  if (key.kind === "oct") {
    const expected = createHmac("sha256", key.secret)
      .update(signingInput, "ascii")
      .digest();
    signatureValid =
      signature.length === expected.length && timingSafeEqual(signature, expected);
  } else {
    try {
      signatureValid = cryptoVerify(
        "RSA-SHA256",
        Buffer.from(signingInput, "ascii"),
        { key: key.publicKey, padding: constants.RSA_PKCS1_PADDING },
        signature,
      );
    } catch {
      signatureValid = false;
    }
  }
  if (!signatureValid) {
    throw new JwtVerificationError("JWT_BAD_SIGNATURE", "signature verification failed");
  }

  const claims = decodeJsonObject(segments[1]!, "token payload");
  const nowSec = nowMs / 1000;
  const tolerance = resolved.clockToleranceSec;

  const exp = numericClaim(claims, "exp");
  if (exp === undefined && resolved.requireExp) {
    throw new JwtVerificationError("JWT_MALFORMED", 'missing required "exp" claim');
  }
  if (exp !== undefined && nowSec >= exp + tolerance) {
    throw new JwtVerificationError("JWT_EXPIRED", "token is expired");
  }
  const nbf = numericClaim(claims, "nbf");
  if (nbf !== undefined && nowSec + tolerance < nbf) {
    throw new JwtVerificationError("JWT_NOT_YET_VALID", "token is not yet valid");
  }
  numericClaim(claims, "iat"); // shape-checked when present, not enforced

  const issuer = stringClaim(claims, "iss");
  if (resolved.issuers !== undefined && (issuer === undefined || !resolved.issuers.has(issuer))) {
    throw new JwtVerificationError(
      "JWT_ISSUER_MISMATCH",
      `issuer "${issuer ?? "(missing)"}" is not accepted`,
    );
  }
  const audienceClaim = claims["aud"];
  let tokenAudiences: string[] = [];
  if (typeof audienceClaim === "string") {
    tokenAudiences = [audienceClaim];
  } else if (Array.isArray(audienceClaim)) {
    if (audienceClaim.some((a) => typeof a !== "string")) {
      throw new JwtVerificationError(
        "JWT_MALFORMED",
        'claim "aud" must be a string or an array of strings',
      );
    }
    tokenAudiences = audienceClaim as string[];
  } else if (audienceClaim !== undefined) {
    throw new JwtVerificationError(
      "JWT_MALFORMED",
      'claim "aud" must be a string or an array of strings',
    );
  }
  if (
    resolved.audiences !== undefined &&
    !tokenAudiences.some((a) => resolved.audiences!.has(a))
  ) {
    throw new JwtVerificationError(
      "JWT_AUDIENCE_MISMATCH",
      "token audience does not include this gateway",
    );
  }

  const subject = stringClaim(claims, "sub");
  const tenantId = stringClaim(claims, resolved.tenantClaim);
  const scopeValue = claims[resolved.scopeClaim];
  let scopes: string[] = [];
  if (typeof scopeValue === "string") {
    scopes = scopeValue.split(/\s+/).filter((s) => s.length > 0);
  } else if (Array.isArray(scopeValue)) {
    if (scopeValue.some((s) => typeof s !== "string")) {
      throw new JwtVerificationError(
        "JWT_MALFORMED",
        `claim "${resolved.scopeClaim}" must be a string or an array of strings`,
      );
    }
    scopes = [...(scopeValue as string[])];
  } else if (scopeValue !== undefined) {
    throw new JwtVerificationError(
      "JWT_MALFORMED",
      `claim "${resolved.scopeClaim}" must be a string or an array of strings`,
    );
  }

  return { subject, tenantId, scopes, claims, kid, algorithm: alg };
}
