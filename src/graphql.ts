/**
 * GraphQL query depth / complexity limiting for a single-endpoint route.
 *
 * REST routes bound work by path; a GraphQL endpoint takes the whole
 * query shape from the caller, so one crafted document can amplify
 * into unbounded upstream work: deeply nested selections, alias
 * fan-out (`a: user { ... } b: user { ... }` × 500), and list fields
 * whose children execute once per element. This module scores a query
 * before it is forwarded and rejects it by name when it crosses the
 * route's declared budget:
 *
 * - Depth: root fields are depth 1; a query exactly at `maxDepth`
 *   passes, one level deeper is `QUERY_TOO_DEEP`.
 * - Complexity: every field occurrence costs its declared weight
 *   (`fieldWeights`, default 1) times the product of the list sizes
 *   of its ancestors. A field carrying a list-size argument (`first`,
 *   `last`, or `limit` by default, literal or resolved from
 *   `variables`) multiplies its subtree, not itself: `users(first: 10)
 *   { id name }` costs 1 + 10 + 10 = 21. Aliases are separate
 *   occurrences and each pays, so alias amplification cannot hide.
 *   Exactly at `maxComplexity` passes; above it is
 *   `QUERY_TOO_COMPLEX` with the score breakdown attached.
 * - Field and alias counts have their own optional caps
 *   (`QUERY_TOO_MANY_FIELDS` / `QUERY_TOO_MANY_ALIASES`).
 * - Introspection fields (`__schema`, `__type`) are rejected
 *   `INTROSPECTION_DISABLED` unless the route opts in with
 *   `allowIntrospection: true`; `__typename` is always allowed.
 * - `@skip(if: true)` / `@include(if: false)` selections (literal or
 *   variable) are excluded from every metric, matching execution.
 *   Fragment spreads and inline fragments are expanded; a fragment
 *   cycle or an unknown fragment fails closed as `QUERY_MALFORMED`,
 *   as does any document outside the supported subset.
 *
 * The verdict carries a shape summary (operation, depth, counts,
 * complexity, most-repeated field names) for audit logs. Variable
 * values are never copied into it — only the resolved list sizes
 * that fed the score are reflected, as numbers inside the total.
 *
 * Honest boundary: the input is the caller's query text (the subset
 * of GraphQL syntax parsed here: operations, fragments, aliases,
 * arguments, directives, variable definitions). This module does not
 * validate against a schema, does not know which fields actually
 * return lists beyond the declared list-size arguments, and does not
 * execute anything; weights and limits are operator policy, not
 * measured upstream cost.
 */

export interface GraphQLRouteConfig {
  /** Maximum selection depth; root fields are depth 1 (default 10). */
  maxDepth?: number;
  /** Maximum complexity score; exactly at the cap passes (default 1000). */
  maxComplexity?: number;
  /** Optional cap on total field occurrences (aliases included). */
  maxFieldCount?: number;
  /** Optional cap on aliased field occurrences. */
  maxAliases?: number;
  /** Per-field-name complexity weight (default weight 1). */
  fieldWeights?: Record<string, number>;
  /** Default weight for fields not in `fieldWeights` (default 1). */
  defaultFieldWeight?: number;
  /**
   * Argument names treated as list sizes multiplying the subtree
   * (default `["first", "last", "limit"]`). A non-positive or
   * non-integer size is `QUERY_MALFORMED`, never silently 1.
   */
  listSizeArguments?: string[];
  /**
   * List size assumed when a list field declares none of the
   * list-size arguments (default 1, i.e. no multiplication). Set it
   * to the upstream's page-size default to charge unpaginated lists.
   * Only fields named in `listFields` get the assumed size.
   */
  assumedListSize?: number;
  /** Field names known to return lists (for `assumedListSize`). */
  listFields?: string[];
  /** Allow `__schema` / `__type` introspection (default false). */
  allowIntrospection?: boolean;
  /**
   * Fold complexity into the tenant quota: an admitted query charges
   * `ceil(complexity / quotaUnitsPerComplexity)` quota units instead
   * of 1 (minimum 1). Omit to charge the usual single unit. The
   * guard itself is judged before quota and the rate-limit bucket,
   * so a rejected query consumes neither.
   */
  quotaUnitsPerComplexity?: number;
}

export interface ResolvedGraphQLConfig {
  maxDepth: number;
  maxComplexity: number;
  maxFieldCount: number | undefined;
  maxAliases: number | undefined;
  fieldWeights: ReadonlyMap<string, number>;
  defaultFieldWeight: number;
  listSizeArguments: ReadonlySet<string>;
  assumedListSize: number;
  listFields: ReadonlySet<string>;
  allowIntrospection: boolean;
  quotaUnitsPerComplexity: number | undefined;
}

export class GraphQLConfigError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "GraphQLConfigError";
  }
}

function positiveInt(value: number | undefined, fallback: number, name: string): number {
  if (value === undefined) return fallback;
  if (!Number.isInteger(value) || value < 1) {
    throw new GraphQLConfigError(`graphql ${name} must be a positive integer`);
  }
  return value;
}

function positiveNumber(value: number | undefined, fallback: number, name: string): number {
  if (value === undefined) return fallback;
  if (!Number.isFinite(value) || value <= 0) {
    throw new GraphQLConfigError(`graphql ${name} must be a positive number`);
  }
  return value;
}

/** Validate and resolve a route's GraphQL guard config. Throws GraphQLConfigError. */
export function resolveGraphQLConfig(
  config: GraphQLRouteConfig,
): ResolvedGraphQLConfig {
  const fieldWeights = new Map<string, number>();
  for (const [field, weight] of Object.entries(config.fieldWeights ?? {})) {
    if (!Number.isFinite(weight) || weight <= 0) {
      throw new GraphQLConfigError(
        `graphql fieldWeights.${field} must be a positive number`,
      );
    }
    fieldWeights.set(field, weight);
  }
  const listSizeArguments = config.listSizeArguments ?? ["first", "last", "limit"];
  if (
    !Array.isArray(listSizeArguments) ||
    listSizeArguments.some((a) => typeof a !== "string" || a.length === 0)
  ) {
    throw new GraphQLConfigError("graphql listSizeArguments must be non-empty strings");
  }
  const listFields = config.listFields ?? [];
  if (
    !Array.isArray(listFields) ||
    listFields.some((f) => typeof f !== "string" || f.length === 0)
  ) {
    throw new GraphQLConfigError("graphql listFields must be non-empty strings");
  }
  return {
    maxDepth: positiveInt(config.maxDepth, 10, "maxDepth"),
    maxComplexity: positiveNumber(config.maxComplexity, 1000, "maxComplexity"),
    maxFieldCount:
      config.maxFieldCount === undefined
        ? undefined
        : positiveInt(config.maxFieldCount, 0, "maxFieldCount"),
    maxAliases:
      config.maxAliases === undefined
        ? undefined
        : positiveInt(config.maxAliases, 0, "maxAliases"),
    fieldWeights,
    defaultFieldWeight: positiveNumber(
      config.defaultFieldWeight,
      1,
      "defaultFieldWeight",
    ),
    listSizeArguments: new Set(listSizeArguments),
    assumedListSize: positiveInt(config.assumedListSize, 1, "assumedListSize"),
    listFields: new Set(listFields),
    allowIntrospection: config.allowIntrospection === true,
    quotaUnitsPerComplexity:
      config.quotaUnitsPerComplexity === undefined
        ? undefined
        : positiveNumber(
            config.quotaUnitsPerComplexity,
            0,
            "quotaUnitsPerComplexity",
          ),
  };
}

export type GraphQLRejectionCode =
  | "QUERY_MALFORMED"
  | "QUERY_TOO_DEEP"
  | "QUERY_TOO_COMPLEX"
  | "QUERY_TOO_MANY_FIELDS"
  | "QUERY_TOO_MANY_ALIASES"
  | "INTROSPECTION_DISABLED";

export interface GraphQLQueryMetrics {
  operationType: "query" | "mutation" | "subscription";
  operationName: string | undefined;
  depth: number;
  fieldCount: number;
  aliasCount: number;
  complexity: number;
  /** Most-repeated field names (name × occurrences), top 5. No variable values. */
  topFields: { field: string; occurrences: number }[];
}

export type GraphQLVerdict =
  | { allowed: true; metrics: GraphQLQueryMetrics; quotaUnits: number }
  | {
      allowed: false;
      code: GraphQLRejectionCode;
      message: string;
      metrics: GraphQLQueryMetrics | undefined;
    };

// ------------------------------------------------------------------ parser

interface Token {
  kind: "name" | "number" | "string" | "punct" | "spread" | "eof";
  value: string;
}

class Malformed extends Error {}

function tokenize(source: string): Token[] {
  const tokens: Token[] = [];
  let i = 0;
  while (i < source.length) {
    const ch = source[i]!;
    if (ch === " " || ch === "\t" || ch === "\n" || ch === "\r" || ch === ",") {
      i += 1;
      continue;
    }
    if (ch === "#") {
      while (i < source.length && source[i] !== "\n") i += 1;
      continue;
    }
    if (source.startsWith("...", i)) {
      tokens.push({ kind: "spread", value: "..." });
      i += 3;
      continue;
    }
    if ("!$&():=@[]{}|".includes(ch)) {
      tokens.push({ kind: "punct", value: ch });
      i += 1;
      continue;
    }
    if (ch === '"') {
      if (source.startsWith('"""', i)) {
        const end = source.indexOf('"""', i + 3);
        if (end === -1) throw new Malformed("unterminated block string");
        tokens.push({ kind: "string", value: source.slice(i + 3, end) });
        i = end + 3;
      } else {
        let j = i + 1;
        let value = "";
        while (j < source.length && source[j] !== '"') {
          if (source[j] === "\\") {
            value += source[j + 1] ?? "";
            j += 2;
          } else if (source[j] === "\n") {
            throw new Malformed("unterminated string");
          } else {
            value += source[j];
            j += 1;
          }
        }
        if (j >= source.length) throw new Malformed("unterminated string");
        tokens.push({ kind: "string", value });
        i = j + 1;
      }
      continue;
    }
    if (/[_A-Za-z]/.test(ch)) {
      let j = i;
      while (j < source.length && /[_0-9A-Za-z]/.test(source[j]!)) j += 1;
      tokens.push({ kind: "name", value: source.slice(i, j) });
      i = j;
      continue;
    }
    if (/[-0-9]/.test(ch)) {
      const match = /^-?(0|[1-9][0-9]*)(\.[0-9]+)?([eE][+-]?[0-9]+)?/.exec(
        source.slice(i),
      );
      if (match === null) throw new Malformed(`invalid number at offset ${i}`);
      tokens.push({ kind: "number", value: match[0] });
      i += match[0].length;
      continue;
    }
    throw new Malformed(`unexpected character ${JSON.stringify(ch)} at offset ${i}`);
  }
  tokens.push({ kind: "eof", value: "" });
  return tokens;
}

type ValueNode =
  | { kind: "variable"; name: string }
  | { kind: "literal"; value: unknown }
  | { kind: "list"; items: ValueNode[] }
  | { kind: "object"; fields: Map<string, ValueNode> };

interface DirectiveNode {
  name: string;
  args: Map<string, ValueNode>;
}

type SelectionNode =
  | {
      kind: "field";
      name: string;
      alias: string | undefined;
      args: Map<string, ValueNode>;
      directives: DirectiveNode[];
      selections: SelectionNode[] | undefined;
    }
  | { kind: "spread"; name: string; directives: DirectiveNode[] }
  | { kind: "inline"; directives: DirectiveNode[]; selections: SelectionNode[] };

interface OperationNode {
  type: "query" | "mutation" | "subscription";
  name: string | undefined;
  selections: SelectionNode[];
}

class Parser {
  private pos = 0;
  constructor(private readonly tokens: Token[]) {}

  private peek(): Token {
    return this.tokens[this.pos]!;
  }
  private next(): Token {
    return this.tokens[this.pos++]!;
  }
  private expectPunct(value: string): void {
    const tok = this.next();
    if (tok.kind !== "punct" || tok.value !== value) {
      throw new Malformed(`expected ${value}, found ${tok.value || tok.kind}`);
    }
  }
  private skipPunct(value: string): boolean {
    const tok = this.peek();
    if (tok.kind === "punct" && tok.value === value) {
      this.pos += 1;
      return true;
    }
    return false;
  }
  private expectName(): string {
    const tok = this.next();
    if (tok.kind !== "name") {
      throw new Malformed(`expected a name, found ${tok.value || tok.kind}`);
    }
    return tok.value;
  }

  parseDocument(): { operations: OperationNode[]; fragments: Map<string, SelectionNode[]> } {
    const operations: OperationNode[] = [];
    const fragments = new Map<string, SelectionNode[]>();
    while (this.peek().kind !== "eof") {
      const tok = this.peek();
      if (tok.kind === "punct" && tok.value === "{") {
        operations.push({
          type: "query",
          name: undefined,
          selections: this.parseSelectionSet(),
        });
      } else if (tok.kind === "name" && ["query", "mutation", "subscription"].includes(tok.value)) {
        this.next();
        const type = tok.value as OperationNode["type"];
        const name = this.peek().kind === "name" ? this.next().value : undefined;
        if (this.peek().kind === "punct" && this.peek().value === "(") {
          this.skipBalancedParens(); // variable definitions
        }
        this.parseDirectives();
        operations.push({ type, name, selections: this.parseSelectionSet() });
      } else if (tok.kind === "name" && tok.value === "fragment") {
        this.next();
        const name = this.expectName();
        if (name === "on") throw new Malformed("fragment name must not be 'on'");
        if (this.expectName() !== "on") throw new Malformed("expected 'on' in fragment");
        this.expectName(); // type condition
        this.parseDirectives();
        if (fragments.has(name)) throw new Malformed(`duplicate fragment ${name}`);
        fragments.set(name, this.parseSelectionSet());
      } else {
        throw new Malformed(`unexpected definition starting with ${tok.value || tok.kind}`);
      }
    }
    if (operations.length === 0) throw new Malformed("document has no operation");
    return { operations, fragments };
  }

  private skipBalancedParens(): void {
    let depth = 0;
    do {
      const tok = this.next();
      if (tok.kind === "eof") throw new Malformed("unterminated variable definitions");
      if (tok.kind === "punct" && tok.value === "(") depth += 1;
      if (tok.kind === "punct" && tok.value === ")") depth -= 1;
    } while (depth > 0);
  }

  private parseDirectives(): DirectiveNode[] {
    const directives: DirectiveNode[] = [];
    while (this.skipPunct("@")) {
      const name = this.expectName();
      const args = this.peek().value === "(" ? this.parseArguments() : new Map();
      directives.push({ name, args });
    }
    return directives;
  }

  private parseArguments(): Map<string, ValueNode> {
    this.expectPunct("(");
    const args = new Map<string, ValueNode>();
    while (!this.skipPunct(")")) {
      const name = this.expectName();
      this.expectPunct(":");
      args.set(name, this.parseValue());
      if (this.peek().kind === "eof") throw new Malformed("unterminated arguments");
    }
    return args;
  }

  private parseValue(): ValueNode {
    const tok = this.next();
    if (tok.kind === "punct" && tok.value === "$") {
      return { kind: "variable", name: this.expectName() };
    }
    if (tok.kind === "number") return { kind: "literal", value: Number(tok.value) };
    if (tok.kind === "string") return { kind: "literal", value: tok.value };
    if (tok.kind === "name") {
      if (tok.value === "true") return { kind: "literal", value: true };
      if (tok.value === "false") return { kind: "literal", value: false };
      if (tok.value === "null") return { kind: "literal", value: null };
      return { kind: "literal", value: tok.value }; // enum
    }
    if (tok.kind === "punct" && tok.value === "[") {
      const items: ValueNode[] = [];
      while (!this.skipPunct("]")) {
        items.push(this.parseValue());
        if (this.peek().kind === "eof") throw new Malformed("unterminated list value");
      }
      return { kind: "list", items };
    }
    if (tok.kind === "punct" && tok.value === "{") {
      const fields = new Map<string, ValueNode>();
      while (!this.skipPunct("}")) {
        const name = this.expectName();
        this.expectPunct(":");
        fields.set(name, this.parseValue());
        if (this.peek().kind === "eof") throw new Malformed("unterminated object value");
      }
      return { kind: "object", fields };
    }
    throw new Malformed(`unexpected value token ${tok.value || tok.kind}`);
  }

  private parseSelectionSet(): SelectionNode[] {
    this.expectPunct("{");
    const selections: SelectionNode[] = [];
    while (!this.skipPunct("}")) {
      selections.push(this.parseSelection());
      if (this.peek().kind === "eof") throw new Malformed("unterminated selection set");
    }
    if (selections.length === 0) throw new Malformed("empty selection set");
    return selections;
  }

  private parseSelection(): SelectionNode {
    const tok = this.peek();
    if (tok.kind === "spread") {
      this.next();
      if (this.peek().kind === "name" && this.peek().value === "on") {
        this.next();
        this.expectName(); // type condition
        const directives = this.parseDirectives();
        return { kind: "inline", directives, selections: this.parseSelectionSet() };
      }
      if (this.peek().kind === "name") {
        const name = this.next().value;
        return { kind: "spread", name, directives: this.parseDirectives() };
      }
      const directives = this.parseDirectives();
      return { kind: "inline", directives, selections: this.parseSelectionSet() };
    }
    let name = this.expectName();
    let alias: string | undefined;
    if (this.skipPunct(":")) {
      alias = name;
      name = this.expectName();
    }
    const args = this.peek().value === "(" ? this.parseArguments() : new Map();
    const directives = this.parseDirectives();
    const selections =
      this.peek().kind === "punct" && this.peek().value === "{"
        ? this.parseSelectionSet()
        : undefined;
    return { kind: "field", name, alias, args, directives, selections };
  }
}

// ---------------------------------------------------------------- analysis

function resolveValue(
  node: ValueNode,
  variables: Record<string, unknown>,
): { found: boolean; value: unknown } {
  if (node.kind === "variable") {
    return node.name in variables
      ? { found: true, value: variables[node.name] }
      : { found: false, value: undefined };
  }
  if (node.kind === "literal") return { found: true, value: node.value };
  return { found: false, value: undefined };
}

/** True when @skip/@include removes the selection from execution. */
function isSkipped(
  directives: DirectiveNode[],
  variables: Record<string, unknown>,
): boolean {
  for (const directive of directives) {
    if (directive.name !== "skip" && directive.name !== "include") continue;
    const ifArg = directive.args.get("if");
    if (ifArg === undefined) {
      throw new Malformed(`@${directive.name} requires an if argument`);
    }
    const resolved = resolveValue(ifArg, variables);
    if (!resolved.found || typeof resolved.value !== "boolean") {
      // Unresolvable condition: the field may execute, so it is
      // counted. Fail closed on cost, not on the query.
      continue;
    }
    if (directive.name === "skip" && resolved.value) return true;
    if (directive.name === "include" && !resolved.value) return true;
  }
  return false;
}

interface Accumulator {
  depth: number;
  fieldCount: number;
  aliasCount: number;
  complexity: number;
  occurrences: Map<string, number>;
  introspection: boolean;
}

function walk(
  selections: SelectionNode[],
  depth: number,
  multiplier: number,
  fragments: Map<string, SelectionNode[]>,
  fragmentStack: Set<string>,
  variables: Record<string, unknown>,
  config: ResolvedGraphQLConfig,
  acc: Accumulator,
): void {
  for (const selection of selections) {
    if (isSkipped(selection.directives, variables)) continue;
    if (selection.kind === "spread") {
      const fragment = fragments.get(selection.name);
      if (fragment === undefined) {
        throw new Malformed(`unknown fragment ${selection.name}`);
      }
      if (fragmentStack.has(selection.name)) {
        throw new Malformed(`fragment cycle through ${selection.name}`);
      }
      fragmentStack.add(selection.name);
      walk(fragment, depth, multiplier, fragments, fragmentStack, variables, config, acc);
      fragmentStack.delete(selection.name);
      continue;
    }
    if (selection.kind === "inline") {
      walk(selection.selections, depth, multiplier, fragments, fragmentStack, variables, config, acc);
      continue;
    }
    acc.fieldCount += 1;
    if (selection.alias !== undefined) acc.aliasCount += 1;
    acc.depth = Math.max(acc.depth, depth);
    acc.occurrences.set(
      selection.name,
      (acc.occurrences.get(selection.name) ?? 0) + 1,
    );
    if (selection.name === "__schema" || selection.name === "__type") {
      acc.introspection = true;
    }
    const weight =
      config.fieldWeights.get(selection.name) ?? config.defaultFieldWeight;
    acc.complexity += weight * multiplier;

    let listSize: number | undefined;
    for (const argName of config.listSizeArguments) {
      const arg = selection.args.get(argName);
      if (arg === undefined) continue;
      const resolved = resolveValue(arg, variables);
      if (!resolved.found) continue; // variable absent: no declared size
      if (
        typeof resolved.value !== "number" ||
        !Number.isInteger(resolved.value) ||
        resolved.value < 1
      ) {
        throw new Malformed(
          `list size argument ${argName} on ${selection.name} must be a positive integer`,
        );
      }
      listSize = resolved.value;
      break;
    }
    if (listSize === undefined && config.listFields.has(selection.name)) {
      listSize = config.assumedListSize;
    }
    if (selection.selections !== undefined) {
      walk(
        selection.selections,
        depth + 1,
        multiplier * (listSize ?? 1),
        fragments,
        fragmentStack,
        variables,
        config,
        acc,
      );
    }
  }
}

/**
 * Score one GraphQL document against a resolved route config.
 * `variables` resolves list-size arguments and @skip/@include
 * conditions; its values never appear in the verdict.
 */
export function analyzeGraphQLQuery(
  query: unknown,
  variables: unknown,
  operationName: unknown,
  config: ResolvedGraphQLConfig,
): GraphQLVerdict {
  const malformed = (message: string): GraphQLVerdict => ({
    allowed: false,
    code: "QUERY_MALFORMED",
    message,
    metrics: undefined,
  });
  if (typeof query !== "string" || query.trim().length === 0) {
    return malformed("query must be a non-empty string");
  }
  if (
    variables !== undefined &&
    (typeof variables !== "object" || variables === null || Array.isArray(variables))
  ) {
    return malformed("variables must be an object when present");
  }
  if (
    operationName !== undefined &&
    operationName !== null &&
    typeof operationName !== "string"
  ) {
    return malformed("operationName must be a string when present");
  }
  const vars = (variables ?? {}) as Record<string, unknown>;
  let document: ReturnType<Parser["parseDocument"]>;
  try {
    document = new Parser(tokenize(query)).parseDocument();
  } catch (err) {
    if (err instanceof Malformed) return malformed(err.message);
    throw err;
  }
  let operation: OperationNode | undefined;
  if (typeof operationName === "string" && operationName.length > 0) {
    operation = document.operations.find((op) => op.name === operationName);
    if (operation === undefined) {
      return malformed(`unknown operation ${operationName}`);
    }
  } else if (document.operations.length === 1) {
    operation = document.operations[0];
  } else {
    return malformed("operationName is required when the document has several operations");
  }
  if (operation === undefined) return malformed("document has no operation");

  const acc: Accumulator = {
    depth: 0,
    fieldCount: 0,
    aliasCount: 0,
    complexity: 0,
    occurrences: new Map(),
    introspection: false,
  };
  try {
    walk(operation.selections, 1, 1, document.fragments, new Set(), vars, config, acc);
  } catch (err) {
    if (err instanceof Malformed) return malformed(err.message);
    throw err;
  }
  const metrics: GraphQLQueryMetrics = {
    operationType: operation.type,
    operationName: operation.name,
    depth: acc.depth,
    fieldCount: acc.fieldCount,
    aliasCount: acc.aliasCount,
    complexity: acc.complexity,
    topFields: [...acc.occurrences.entries()]
      .map(([field, occurrences]) => ({ field, occurrences }))
      .sort((a, b) => b.occurrences - a.occurrences || a.field.localeCompare(b.field))
      .slice(0, 5),
  };
  const reject = (code: GraphQLRejectionCode, message: string): GraphQLVerdict => ({
    allowed: false,
    code,
    message,
    metrics,
  });
  if (acc.introspection && !config.allowIntrospection) {
    return reject(
      "INTROSPECTION_DISABLED",
      "GraphQL introspection (__schema/__type) is disabled on this route",
    );
  }
  if (acc.depth > config.maxDepth) {
    return reject(
      "QUERY_TOO_DEEP",
      `query depth ${acc.depth} exceeds the route limit ${config.maxDepth}`,
    );
  }
  if (config.maxFieldCount !== undefined && acc.fieldCount > config.maxFieldCount) {
    return reject(
      "QUERY_TOO_MANY_FIELDS",
      `query selects ${acc.fieldCount} fields, over the route limit ${config.maxFieldCount}`,
    );
  }
  if (config.maxAliases !== undefined && acc.aliasCount > config.maxAliases) {
    return reject(
      "QUERY_TOO_MANY_ALIASES",
      `query uses ${acc.aliasCount} aliases, over the route limit ${config.maxAliases}`,
    );
  }
  if (acc.complexity > config.maxComplexity) {
    return reject(
      "QUERY_TOO_COMPLEX",
      `query complexity ${acc.complexity} exceeds the route limit ${config.maxComplexity}`,
    );
  }
  const quotaUnits =
    config.quotaUnitsPerComplexity === undefined
      ? 1
      : Math.max(1, Math.ceil(acc.complexity / config.quotaUnitsPerComplexity));
  return { allowed: true, metrics, quotaUnits };
}

export interface GraphQLRouteStats {
  prefix: string;
  checked: number;
  admitted: number;
  rejected: number;
  rejectionsByCode: Record<string, number>;
  /** Sum of complexity over admitted queries. */
  admittedComplexity: number;
  maxAdmittedComplexity: number;
}
