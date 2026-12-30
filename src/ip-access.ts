/**
 * CIDR allow/deny access control, declared per route and/or
 * gateway-wide and resolved once at construction.
 *
 *   ipAccess: {
 *     allow: ["203.0.113.0/24", "2001:db8:1::/48"],
 *     deny: ["203.0.113.66/32"],
 *     trustedProxies: ["10.0.0.0/8"],
 *   }
 *
 * Semantics, pinned by behavior tests:
 *
 * - The network gate runs before authentication (and before CORS
 *   preflights): a caller outside the policy learns nothing about
 *   credentials or scopes, and a denied request is metered
 *   unattributed, so probing with someone else's key charges them
 *   nothing. Denials answer `403 IP_NOT_ALLOWED` with a named
 *   `reason`; the configured ranges are never echoed back.
 * - `deny` wins over `allow`: an address matching both is denied.
 *   A non-empty `allow` is an allowlist (no match = denied); with
 *   no `allow`, every address not denied passes.
 * - Merge rule: a route `allow` replaces the gateway-wide `allow`
 *   wholesale (the route is the more specific declaration), `deny`
 *   accumulates across both levels (a route can never escape a
 *   gateway-wide deny), `trustedProxies` is route-or-gateway, and
 *   a route opts out of a gateway-wide policy entirely with
 *   `{ enabled: false }`.
 * - Forwarded addresses are distrusted by default:
 *   `X-Forwarded-For` is ignored unless the transport peer itself
 *   matches `trustedProxies`. When it does, the chain
 *   `[...forwarded, peer]` is walked right to left past trusted
 *   hops and the first untrusted address is the client; if every
 *   hop is trusted the leftmost forwarded address is the client.
 *   A malformed forwarded entry from a trusted peer fails closed
 *   (`invalid-forwarded-for`) instead of being skipped, because a
 *   skipped entry is exactly how a spoofed prefix would smuggle a
 *   fake client past the walk. Entries carrying ports
 *   (`203.0.113.7:8443`) are malformed here: X-Forwarded-For
 *   carries addresses, not endpoints.
 * - A missing or unparseable transport peer address on a route
 *   with a policy fails closed (`missing-client-ip` /
 *   `invalid-client-ip`): a policy the gateway cannot judge is a
 *   policy that does not admit.
 * - IPv4 and IPv6 ranges both match, including IPv4-mapped IPv6
 *   peers (`::ffff:203.0.113.7`, the form `node:http` reports for
 *   IPv4 sockets on a dual-stack listener) against IPv4 ranges
 *   and vice versa. Host bits in a declared range are masked off
 *   (`203.0.113.7/24` is the `203.0.113.0/24` network); a bare
 *   address is a host route (`/32` or `/128`).
 *
 * Malformed declarations fail closed at construction: unknown
 * keys, empty lists (omit the field instead; deny-everything is
 * `deny: ["0.0.0.0/0", "::/0"]`), bad addresses, out-of-range
 * prefix lengths, leading-zero IPv4 octets, zone ids, and lists
 * over the size cap.
 *
 * Honest boundary: the peer address is supplied by the transport
 * (`GatewayRequest.clientIp`; the `node:http` adapter fills it
 * from the socket). This module judges addresses, it does not
 * prove them: behind a proxy the policy is only as sound as the
 * `trustedProxies` declaration, and a caller who can reach the
 * gateway directly while spoofing a trusted peer address at the
 * network layer is outside this model. The RFC 7239 `Forwarded`
 * header is not read; `X-Forwarded-For` is the one forwarded
 * surface. Admin and OpenAPI endpoints are operator/documentation
 * surface and are not network-gated (the admin key still applies).
 */

export interface IpAccessConfig {
  /**
   * CIDR ranges (or bare addresses) allowed to call the route.
   * When present and non-empty, a client matching none of them is
   * denied. A route `allow` replaces the gateway-wide `allow`.
   */
  allow?: string[];
  /**
   * CIDR ranges always denied, judged before `allow`. Gateway-wide
   * and route denies accumulate; a route cannot remove a
   * gateway-wide deny.
   */
  deny?: string[];
  /**
   * CIDR ranges whose `X-Forwarded-For` header may be believed.
   * The transport peer must match one of these before any
   * forwarded address is considered. Route value replaces the
   * gateway-wide value.
   */
  trustedProxies?: string[];
  /**
   * `false` on a route opts it out of a gateway-wide policy.
   * `false` gateway-wide disables the default; routes may still
   * declare their own policy.
   */
  enabled?: boolean;
}

/** One parsed IP address. `text` is the canonical form. */
export interface ParsedIp {
  version: 4 | 6;
  /** Address bits as an integer (32-bit or 128-bit range). */
  value: bigint;
  /** Canonical text: dotted quad, or RFC 5952-style IPv6. */
  text: string;
}

/** One parsed CIDR range with host bits masked off. */
export interface CidrRange {
  version: 4 | 6;
  /** Network address bits (host bits zero). */
  network: bigint;
  prefixLength: number;
  /** Canonical `network/prefix` text. */
  text: string;
}

/** A validated policy with ranges parsed and duplicates removed. */
export interface ResolvedIpAccessPolicy {
  allow: CidrRange[];
  deny: CidrRange[];
  trustedProxies: CidrRange[];
}

/** Why a request was denied; `allowed` when it passed. */
export type IpAccessReason =
  | "allowed"
  | "denylist"
  | "not-in-allowlist"
  | "missing-client-ip"
  | "invalid-client-ip"
  | "invalid-forwarded-for";

/** How the client address was derived from peer + forwarded header. */
export type ForwardedHandling = "none" | "ignored-untrusted" | "resolved";

export interface IpAccessVerdict {
  allowed: boolean;
  reason: IpAccessReason;
  /** Canonical client address judged; absent when none could be derived. */
  clientIp?: string;
  forwarded: ForwardedHandling;
  /** Range that decided a denylist/allow verdict; never sent to callers. */
  matchedCidr?: string;
}

/** Per-route counters, as exposed to operators. */
export interface IpAccessRouteStats {
  route: string;
  allow: string[];
  deny: string[];
  trustedProxies: string[];
  checked: number;
  allowed: number;
  denied: number;
  deniedByDenylist: number;
  deniedNotInAllowlist: number;
  /** Missing/invalid peer or malformed forwarded chain. */
  deniedUnjudgeable: number;
  /** Requests whose client address came from X-Forwarded-For. */
  forwardedResolved: number;
  /** Requests carrying X-Forwarded-For from an untrusted peer (ignored). */
  forwardedIgnored: number;
}

export class IpAccessConfigError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "IpAccessConfigError";
  }
}

/** Bound on each declared list, so a config typo cannot bloat matching. */
export const MAX_IP_ACCESS_RANGES = 512;

// ------------------------------------------------------------- parsing

function parseIpv4(text: string): bigint | undefined {
  const parts = text.split(".");
  if (parts.length !== 4) return undefined;
  let value = 0n;
  for (const part of parts) {
    // Strict dotted quad: decimal, no leading zeros ("010" is the
    // classic octal-ambiguity spoof), no signs or spaces.
    if (!/^(0|[1-9]\d{0,2})$/.test(part)) return undefined;
    const octet = Number(part);
    if (octet > 255) return undefined;
    value = (value << 8n) | BigInt(octet);
  }
  return value;
}

function parseIpv6(text: string): bigint | undefined {
  if (text.length === 0 || text.includes("%")) return undefined; // no zone ids
  const halves = text.split("::");
  if (halves.length > 2) return undefined;
  const parseSide = (side: string, allowV4Tail: boolean): number[] | undefined => {
    if (side === "") return [];
    const groups: number[] = [];
    const parts = side.split(":");
    for (let i = 0; i < parts.length; i++) {
      const part = parts[i]!;
      if (part.includes(".")) {
        if (!allowV4Tail || i !== parts.length - 1) return undefined;
        const v4 = parseIpv4(part);
        if (v4 === undefined) return undefined;
        groups.push(Number(v4 >> 16n), Number(v4 & 0xffffn));
        continue;
      }
      if (!/^[0-9a-fA-F]{1,4}$/.test(part)) return undefined;
      groups.push(parseInt(part, 16));
    }
    return groups;
  };
  let groups: number[];
  if (halves.length === 2) {
    const head = parseSide(halves[0]!, false);
    const tail = parseSide(halves[1]!, true);
    if (head === undefined || tail === undefined) return undefined;
    // "::" must compress at least one group of zeros.
    if (head.length + tail.length > 7) return undefined;
    groups = [
      ...head,
      ...Array.from({ length: 8 - head.length - tail.length }, () => 0),
      ...tail,
    ];
  } else {
    const all = parseSide(text, true);
    if (all === undefined || all.length !== 8) return undefined;
    groups = all;
  }
  let value = 0n;
  for (const group of groups) value = (value << 16n) | BigInt(group);
  return value;
}

function formatIpv4(value: bigint): string {
  return [24n, 16n, 8n, 0n].map((shift) => String((value >> shift) & 0xffn)).join(".");
}

function isV4Mapped(value: bigint): boolean {
  return value >> 32n === 0xffffn;
}

function formatIpv6(value: bigint): string {
  if (isV4Mapped(value)) return `::ffff:${formatIpv4(value & 0xffffffffn)}`;
  const groups: number[] = [];
  for (let i = 7; i >= 0; i--) groups.push(Number((value >> BigInt(i * 16)) & 0xffffn));
  // Compress the longest run of zero groups (at least two; a lone
  // zero stays "0", per RFC 5952). First run wins ties.
  let bestStart = -1;
  let bestLength = 0;
  for (let i = 0; i < 8; ) {
    if (groups[i] !== 0) {
      i++;
      continue;
    }
    let j = i;
    while (j < 8 && groups[j] === 0) j++;
    if (j - i > bestLength) {
      bestStart = i;
      bestLength = j - i;
    }
    i = j;
  }
  const hex = groups.map((g) => g.toString(16));
  if (bestLength < 2) return hex.join(":");
  const head = hex.slice(0, bestStart).join(":");
  const tail = hex.slice(bestStart + bestLength).join(":");
  return `${head}::${tail}`;
}

/**
 * Parse one IP address strictly. Returns `undefined` for anything
 * malformed: leading-zero octets, zone ids, ports, brackets,
 * whitespace. Surrounding whitespace is the caller's to trim.
 */
export function parseIpAddress(text: string): ParsedIp | undefined {
  if (typeof text !== "string" || text.length === 0 || text.trim() !== text) {
    return undefined;
  }
  if (text.includes(":")) {
    const value = parseIpv6(text);
    return value === undefined
      ? undefined
      : { version: 6, value, text: formatIpv6(value) };
  }
  const value = parseIpv4(text);
  return value === undefined
    ? undefined
    : { version: 4, value, text: formatIpv4(value) };
}

/**
 * Parse one CIDR range (`"203.0.113.0/24"`, `"2001:db8::/32"`) or
 * bare address (host route). Host bits are masked off. Returns
 * `undefined` when malformed.
 */
export function parseCidr(text: string): CidrRange | undefined {
  if (typeof text !== "string" || text.length === 0 || text.trim() !== text) {
    return undefined;
  }
  const slash = text.lastIndexOf("/");
  const addressText = slash === -1 ? text : text.slice(0, slash);
  const ip = parseIpAddress(addressText);
  if (ip === undefined) return undefined;
  const bits = ip.version === 4 ? 32 : 128;
  let prefixLength = bits;
  if (slash !== -1) {
    const prefixText = text.slice(slash + 1);
    if (!/^(0|[1-9]\d{0,2})$/.test(prefixText)) return undefined;
    prefixLength = Number(prefixText);
    if (prefixLength > bits) return undefined;
  }
  const hostBits = BigInt(bits - prefixLength);
  const network = hostBits === 0n ? ip.value : (ip.value >> hostBits) << hostBits;
  const networkText =
    ip.version === 4 ? formatIpv4(network) : formatIpv6(network);
  return {
    version: ip.version,
    network,
    prefixLength,
    text: `${networkText}/${prefixLength}`,
  };
}

/**
 * Whether `ip` falls inside `range`. Cross-version checks go
 * through the IPv4-mapped form: an IPv4 client matches an
 * IPv6 range covering `::ffff:<client>`, and a mapped IPv6
 * client matches IPv4 ranges. A non-mapped IPv6 client never
 * matches an IPv4 range.
 */
export function cidrContains(range: CidrRange, ip: ParsedIp): boolean {
  const candidates: { version: 4 | 6; value: bigint }[] = [
    { version: ip.version, value: ip.value },
  ];
  if (ip.version === 4) {
    candidates.push({ version: 6, value: 0xffff00000000n | ip.value });
  } else if (isV4Mapped(ip.value)) {
    candidates.push({ version: 4, value: ip.value & 0xffffffffn });
  }
  for (const candidate of candidates) {
    if (candidate.version !== range.version) continue;
    const bits = range.version === 4 ? 32 : 128;
    const hostBits = BigInt(bits - range.prefixLength);
    const masked =
      hostBits === 0n ? candidate.value : (candidate.value >> hostBits) << hostBits;
    if (masked === range.network) return true;
  }
  return false;
}

// ------------------------------------------------------------ resolving

const KNOWN_KEYS = new Set(["allow", "deny", "trustedProxies", "enabled"]);

function resolveList(
  list: string[] | undefined,
  where: string,
): CidrRange[] | undefined {
  if (list === undefined) return undefined;
  if (!Array.isArray(list) || list.length === 0) {
    throw new IpAccessConfigError(
      `${where} must be a non-empty array of CIDR ranges when set (omit the field for no restriction; deny-everything is deny: ["0.0.0.0/0", "::/0"])`,
    );
  }
  if (list.length > MAX_IP_ACCESS_RANGES) {
    throw new IpAccessConfigError(
      `${where} declares ${list.length} ranges; the cap is ${MAX_IP_ACCESS_RANGES}`,
    );
  }
  const byText = new Map<string, CidrRange>();
  for (const entry of list) {
    const range = typeof entry === "string" ? parseCidr(entry) : undefined;
    if (range === undefined) {
      throw new IpAccessConfigError(
        `${where} entry is not a valid CIDR range or address: ${String(entry)}`,
      );
    }
    byText.set(range.text, range);
  }
  return [...byText.values()];
}

function validateConfig(config: IpAccessConfig, where: string): void {
  if (typeof config !== "object" || config === null || Array.isArray(config)) {
    throw new IpAccessConfigError(`${where} must be an object`);
  }
  for (const key of Object.keys(config)) {
    if (!KNOWN_KEYS.has(key)) {
      throw new IpAccessConfigError(`${where} has unknown field: ${key}`);
    }
  }
  if (config.enabled !== undefined && typeof config.enabled !== "boolean") {
    throw new IpAccessConfigError(`${where}.enabled must be a boolean`);
  }
  // Parse every list even when disabled: a typo'd range in an
  // opted-out policy is still a config error worth surfacing.
  resolveList(config.allow, `${where}.allow`);
  resolveList(config.deny, `${where}.deny`);
  resolveList(config.trustedProxies, `${where}.trustedProxies`);
}

/**
 * Merge a gateway-wide policy with a route policy into the
 * resolved policy for one route, or `undefined` when no policy
 * applies. Throws `IpAccessConfigError` on malformed declarations.
 */
export function resolveIpAccessPolicy(
  gateway: IpAccessConfig | undefined,
  route: IpAccessConfig | undefined,
  where: string,
): ResolvedIpAccessPolicy | undefined {
  if (gateway !== undefined) validateConfig(gateway, "ipAccess");
  if (route !== undefined) validateConfig(route, where);
  if (route?.enabled === false) return undefined;
  const effectiveGateway = gateway?.enabled === false ? undefined : gateway;
  if (effectiveGateway === undefined && route === undefined) return undefined;
  const allow =
    resolveList(route?.allow, `${where}.allow`) ??
    resolveList(effectiveGateway?.allow, "ipAccess.allow") ??
    [];
  const denyByText = new Map<string, CidrRange>();
  for (const range of resolveList(effectiveGateway?.deny, "ipAccess.deny") ?? []) {
    denyByText.set(range.text, range);
  }
  for (const range of resolveList(route?.deny, `${where}.deny`) ?? []) {
    denyByText.set(range.text, range);
  }
  const trustedProxies =
    resolveList(route?.trustedProxies, `${where}.trustedProxies`) ??
    resolveList(effectiveGateway?.trustedProxies, "ipAccess.trustedProxies") ??
    [];
  return { allow, deny: [...denyByText.values()], trustedProxies };
}

// -------------------------------------------------------------- judging

/**
 * Judge one request against a resolved policy. `peerIp` is the
 * transport peer address; `forwardedFor` is the raw
 * `X-Forwarded-For` header value when present.
 */
export function judgeIpAccess(
  policy: ResolvedIpAccessPolicy,
  peerIp: string | undefined,
  forwardedFor: string | undefined,
): IpAccessVerdict {
  if (peerIp === undefined || peerIp.trim().length === 0) {
    return { allowed: false, reason: "missing-client-ip", forwarded: "none" };
  }
  const peer = parseIpAddress(peerIp.trim());
  if (peer === undefined) {
    return { allowed: false, reason: "invalid-client-ip", forwarded: "none" };
  }
  let client = peer;
  let forwarded: ForwardedHandling = "none";
  if (forwardedFor !== undefined && forwardedFor.trim().length > 0) {
    const peerTrusted = policy.trustedProxies.some((range) =>
      cidrContains(range, peer),
    );
    if (!peerTrusted) {
      // The classic spoof: an untrusted caller naming an allowed
      // address. The header is ignored whole, malformed or not.
      forwarded = "ignored-untrusted";
    } else {
      const entries = forwardedFor.split(",").map((entry) => entry.trim());
      const chain: ParsedIp[] = [];
      for (const entry of entries) {
        const parsed = parseIpAddress(entry);
        if (parsed === undefined) {
          return {
            allowed: false,
            reason: "invalid-forwarded-for",
            forwarded: "resolved",
          };
        }
        chain.push(parsed);
      }
      // Walk right to left past trusted hops; the first untrusted
      // address is the client. Entries left of it are whatever
      // that client claimed and are never believed.
      forwarded = "resolved";
      client = chain[0]!;
      for (let i = chain.length - 1; i >= 0; i--) {
        const hop = chain[i]!;
        if (!policy.trustedProxies.some((range) => cidrContains(range, hop))) {
          client = hop;
          break;
        }
      }
    }
  }
  for (const range of policy.deny) {
    if (cidrContains(range, client)) {
      return {
        allowed: false,
        reason: "denylist",
        clientIp: client.text,
        forwarded,
        matchedCidr: range.text,
      };
    }
  }
  if (policy.allow.length > 0) {
    const matched = policy.allow.find((range) => cidrContains(range, client));
    if (matched === undefined) {
      return {
        allowed: false,
        reason: "not-in-allowlist",
        clientIp: client.text,
        forwarded,
      };
    }
    return {
      allowed: true,
      reason: "allowed",
      clientIp: client.text,
      forwarded,
      matchedCidr: matched.text,
    };
  }
  return { allowed: true, reason: "allowed", clientIp: client.text, forwarded };
}
