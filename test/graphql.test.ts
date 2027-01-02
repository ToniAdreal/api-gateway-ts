import assert from "node:assert/strict";
import { test } from "node:test";
import {
  analyzeGraphQLQuery,
  ApiGateway,
  GatewayConfigError,
  resolveGraphQLConfig,
  type GatewayResponse,
  type GraphQLRouteConfig,
} from "../src/gateway.js";

function analyze(
  query: unknown,
  config: GraphQLRouteConfig = {},
  variables?: unknown,
  operationName?: unknown,
) {
  return analyzeGraphQLQuery(
    query,
    variables,
    operationName,
    resolveGraphQLConfig(config),
  );
}

function codeOf(res: GatewayResponse): string {
  return (JSON.parse(res.body as string) as { error: { code: string } }).error.code;
}

// ------------------------------------------------------------ scoring

test("depth: root fields are depth 1 and exactly maxDepth passes", () => {
  const query = "{ a { b { c { id } } } }";
  const atLimit = analyze(query, { maxDepth: 4 });
  assert.equal(atLimit.allowed, true);
  if (atLimit.allowed) assert.equal(atLimit.metrics.depth, 4);
  const over = analyze(query, { maxDepth: 3 });
  assert.equal(over.allowed, false);
  if (!over.allowed) {
    assert.equal(over.code, "QUERY_TOO_DEEP");
    assert.equal(over.metrics?.depth, 4);
  }
});

test("list size multiplies the subtree, not the field itself", () => {
  // users(1) + id×10 + name×10 = 21
  const verdict = analyze("{ users(first: 10) { id name } }");
  assert.equal(verdict.allowed, true);
  if (verdict.allowed) {
    assert.equal(verdict.metrics.complexity, 21);
    assert.equal(verdict.metrics.fieldCount, 3);
  }
  // Nested lists compound: a(1) + b×5(5) + id×5×4(20) = 26
  const nested = analyze("{ a(first: 5) { b(first: 4) { id } } }");
  assert.equal(nested.allowed, true);
  if (nested.allowed) assert.equal(nested.metrics.complexity, 26);
});

test("list size resolves from variables; bad sizes fail closed", () => {
  const verdict = analyze(
    "query($n: Int) { users(first: $n) { id } }",
    {},
    { n: 7 },
  );
  assert.equal(verdict.allowed, true);
  if (verdict.allowed) assert.equal(verdict.metrics.complexity, 8);
  for (const bad of [0, -3, 2.5, "10"]) {
    const rejected = analyze(
      "query($n: Int) { users(first: $n) { id } }",
      {},
      { n: bad },
    );
    assert.equal(rejected.allowed, false, `size ${String(bad)}`);
    if (!rejected.allowed) assert.equal(rejected.code, "QUERY_MALFORMED");
  }
});

test("aliases each pay: alias amplification cannot hide", () => {
  const query = "{ a: user { id } b: user { id } c: user { id } }";
  const verdict = analyze(query, { maxComplexity: 6 });
  assert.equal(verdict.allowed, true);
  if (verdict.allowed) {
    assert.equal(verdict.metrics.complexity, 6);
    assert.equal(verdict.metrics.aliasCount, 3);
    assert.ok(
      verdict.metrics.topFields.some(
        (entry) => entry.field === "user" && entry.occurrences === 3,
      ),
    );
  }
  const over = analyze(query, { maxComplexity: 5 });
  assert.equal(over.allowed, false);
  if (!over.allowed) assert.equal(over.code, "QUERY_TOO_COMPLEX");
  const aliasCap = analyze(query, { maxAliases: 2 });
  assert.equal(aliasCap.allowed, false);
  if (!aliasCap.allowed) assert.equal(aliasCap.code, "QUERY_TOO_MANY_ALIASES");
});

test("field weights and field-count cap", () => {
  const verdict = analyze(
    "{ search { id } me { id } }",
    { fieldWeights: { search: 25 }, maxComplexity: 28 },
  );
  assert.equal(verdict.allowed, true);
  if (verdict.allowed) assert.equal(verdict.metrics.complexity, 28);
  const over = analyze("{ a b c d }", { maxFieldCount: 3 });
  assert.equal(over.allowed, false);
  if (!over.allowed) assert.equal(over.code, "QUERY_TOO_MANY_FIELDS");
});

test("assumed list size charges declared list fields without a size argument", () => {
  const verdict = analyze("{ users { id } }", {
    listFields: ["users"],
    assumedListSize: 50,
  });
  assert.equal(verdict.allowed, true);
  if (verdict.allowed) assert.equal(verdict.metrics.complexity, 51);
  // An explicit size wins over the assumption.
  const explicit = analyze("{ users(first: 2) { id } }", {
    listFields: ["users"],
    assumedListSize: 50,
  });
  assert.equal(explicit.allowed, true);
  if (explicit.allowed) assert.equal(explicit.metrics.complexity, 3);
});

// ------------------------------------------------------- document shape

test("fragments expand, cycles and unknown fragments fail closed", () => {
  const verdict = analyze(`
    { user { ...UserBits } }
    fragment UserBits on User { id friends(first: 3) { id } }
  `);
  assert.equal(verdict.allowed, true);
  if (verdict.allowed) {
    // user 1 + id 1 + friends 1 + id×3 = 6, depth 3
    assert.equal(verdict.metrics.complexity, 6);
    assert.equal(verdict.metrics.depth, 3);
  }
  const cycle = analyze(`
    { user { ...A } }
    fragment A on User { ...B }
    fragment B on User { ...A }
  `);
  assert.equal(cycle.allowed, false);
  if (!cycle.allowed) assert.equal(cycle.code, "QUERY_MALFORMED");
  const unknown = analyze("{ user { ...Nope } }");
  assert.equal(unknown.allowed, false);
  if (!unknown.allowed) assert.equal(unknown.code, "QUERY_MALFORMED");
});

test("inline fragments add no depth of their own", () => {
  const verdict = analyze("{ node { ... on User { id } } }", { maxDepth: 2 });
  assert.equal(verdict.allowed, true);
  if (verdict.allowed) assert.equal(verdict.metrics.depth, 2);
});

test("@skip/@include exclude selections; unresolvable conditions still count", () => {
  const skipped = analyze("{ a @skip(if: true) b @include(if: false) c }");
  assert.equal(skipped.allowed, true);
  if (skipped.allowed) assert.equal(skipped.metrics.fieldCount, 1);
  const variable = analyze(
    "query($flag: Boolean!) { a @include(if: $flag) b }",
    {},
    { flag: false },
  );
  assert.equal(variable.allowed, true);
  if (variable.allowed) assert.equal(variable.metrics.fieldCount, 1);
  const unresolvable = analyze("query($flag: Boolean!) { a @skip(if: $flag) b }");
  assert.equal(unresolvable.allowed, true);
  if (unresolvable.allowed) assert.equal(unresolvable.metrics.fieldCount, 2);
});

test("introspection is disabled by name unless the route opts in", () => {
  for (const query of ["{ __schema { types { name } } }", "{ __type(name: \"User\") { name } }"]) {
    const verdict = analyze(query);
    assert.equal(verdict.allowed, false, query);
    if (!verdict.allowed) assert.equal(verdict.code, "INTROSPECTION_DISABLED");
  }
  assert.equal(analyze("{ __typename }").allowed, true);
  assert.equal(
    analyze("{ __schema { queryType { name } } }", { allowIntrospection: true })
      .allowed,
    true,
  );
});

test("malformed documents and envelopes fail closed", () => {
  for (const query of ["", "   ", "{ user { ", "{ }", "query", "{ user( }", 42, null]) {
    const verdict = analyze(query);
    assert.equal(verdict.allowed, false, JSON.stringify(query));
    if (!verdict.allowed) assert.equal(verdict.code, "QUERY_MALFORMED");
  }
  const badVars = analyze("{ a }", {}, [1, 2]);
  assert.equal(badVars.allowed, false);
  if (!badVars.allowed) assert.equal(badVars.code, "QUERY_MALFORMED");
});

test("operation selection: name required for several operations", () => {
  const doc = "query A { a } mutation B { b }";
  const ambiguous = analyze(doc);
  assert.equal(ambiguous.allowed, false);
  if (!ambiguous.allowed) assert.equal(ambiguous.code, "QUERY_MALFORMED");
  const picked = analyze(doc, {}, undefined, "B");
  assert.equal(picked.allowed, true);
  if (picked.allowed) {
    assert.equal(picked.metrics.operationType, "mutation");
    assert.equal(picked.metrics.operationName, "B");
  }
  const unknown = analyze(doc, {}, undefined, "C");
  assert.equal(unknown.allowed, false);
  if (!unknown.allowed) assert.equal(unknown.code, "QUERY_MALFORMED");
});

test("quota units fold complexity with a floor of one", () => {
  const verdict = analyze("{ users(first: 10) { id name } }", {
    quotaUnitsPerComplexity: 10,
  });
  assert.equal(verdict.allowed, true);
  if (verdict.allowed) assert.equal(verdict.quotaUnits, 3); // ceil(21/10)
  const small = analyze("{ me { id } }", { quotaUnitsPerComplexity: 10 });
  assert.equal(small.allowed, true);
  if (small.allowed) assert.equal(small.quotaUnits, 1);
  const plain = analyze("{ me { id } }");
  assert.equal(plain.allowed, true);
  if (plain.allowed) assert.equal(plain.quotaUnits, 1);
});

test("invalid guard config is a construction error", () => {
  assert.throws(() => resolveGraphQLConfig({ maxDepth: 0 }), /maxDepth/);
  assert.throws(
    () => resolveGraphQLConfig({ fieldWeights: { search: -1 } }),
    /fieldWeights/,
  );
  assert.throws(
    () =>
      new ApiGateway({
        routes: [
          { prefix: "/graphql", upstream: "api", graphql: { maxComplexity: 0 } },
        ],
        upstreams: { api: () => ({ status: 200, body: "{}" }) },
      }),
    GatewayConfigError,
  );
});

// ------------------------------------------------------------- gateway

function makeGateway(graphql: GraphQLRouteConfig, extra: object = {}) {
  let upstreamCalls = 0;
  const gateway = new ApiGateway({
    routes: [{ prefix: "/graphql", upstream: "api", graphql }],
    upstreams: {
      api: () => {
        upstreamCalls += 1;
        return {
          status: 200,
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ data: {} }),
        };
      },
    },
    adminKey: "test-admin-key",
    abuse: { windowMs: 10_000, burstLimit: 1000, banDurationMs: 30_000 },
    ...extra,
  });
  const key = gateway.createKey({ allowedPrefixes: ["/graphql"], label: "gql" });
  const call = (body: unknown, method = "POST", path = "/graphql") =>
    gateway.handle({
      method,
      path,
      headers: { "x-api-key": key.apiKey, "content-type": "application/json" },
      body: typeof body === "string" ? body : JSON.stringify(body),
    });
  return { gateway, call, calls: () => upstreamCalls };
}

test("gateway admits a query in budget and stamps complexity headers", async () => {
  const { gateway, call, calls } = makeGateway({ maxDepth: 5, maxComplexity: 100 });
  const res = await call({ query: "{ users(first: 10) { id name } }" });
  assert.equal(res.status, 200);
  assert.equal(res.headers["x-graphql-complexity"], "21");
  assert.equal(res.headers["x-graphql-depth"], "2");
  assert.equal(calls(), 1);
  const stats = gateway.graphqlStats();
  assert.equal(stats.length, 1);
  assert.equal(stats[0]?.admitted, 1);
  assert.equal(stats[0]?.admittedComplexity, 21);
});

test("gateway rejects over-budget queries by name before the upstream", async () => {
  const { gateway, call, calls } = makeGateway({ maxDepth: 2, maxComplexity: 10 });
  const deep = await call({ query: "{ a { b { c } } }" });
  assert.equal(deep.status, 400);
  assert.equal(codeOf(deep), "QUERY_TOO_DEEP");
  const complex = await call({ query: "{ users(first: 50) { id } }" });
  assert.equal(complex.status, 400);
  assert.equal(codeOf(complex), "QUERY_TOO_COMPLEX");
  const body = JSON.parse(complex.body as string) as {
    error: { complexity: number; limits: { maxComplexity: number } };
  };
  assert.equal(body.error.complexity, 51);
  assert.equal(body.error.limits.maxComplexity, 10);
  const introspection = await call({ query: "{ __schema { types { name } } }" });
  assert.equal(codeOf(introspection), "INTROSPECTION_DISABLED");
  const malformed = await call("not json");
  assert.equal(codeOf(malformed), "QUERY_MALFORMED");
  assert.equal(calls(), 0);
  const stats = gateway.graphqlStats()[0]!;
  assert.equal(stats.rejected, 4);
  assert.equal(stats.rejectionsByCode["QUERY_TOO_COMPLEX"], 1);
});

test("batch: every envelope is judged, one bad query rejects the batch", async () => {
  const { call, calls } = makeGateway({ maxComplexity: 10 });
  const ok = await call([{ query: "{ a }" }, { query: "{ b { id } }" }]);
  assert.equal(ok.status, 200);
  assert.equal(ok.headers["x-graphql-complexity"], "3");
  const bad = await call([
    { query: "{ a }" },
    { query: "{ users(first: 50) { id } }" },
  ]);
  assert.equal(bad.status, 400);
  assert.equal(codeOf(bad), "QUERY_TOO_COMPLEX");
  assert.equal(calls(), 1);
});

test("GET carries the query in the query string", async () => {
  const { gateway, calls } = makeGateway({ maxComplexity: 10 });
  const key = gateway.createKey({ allowedPrefixes: ["/graphql"] });
  const query = encodeURIComponent("{ users(first: 50) { id } }");
  const res = await gateway.handle({
    method: "GET",
    path: `/graphql?query=${query}`,
    headers: { "x-api-key": key.apiKey },
  });
  assert.equal(res.status, 400);
  assert.equal(codeOf(res), "QUERY_TOO_COMPLEX");
  assert.equal(calls(), 0);
});

test("complexity folds into the tenant quota; rejection consumes nothing", async () => {
  const { gateway, call, calls } = makeGateway(
    { maxComplexity: 1000, quotaUnitsPerComplexity: 10 },
    {
      tenants: [
        { id: "default", quota: { limit: 3, windowMs: 60_000, overage: "hard" } },
      ],
    },
  );
  // Complexity 21 → 3 units: exactly the limit, admitted.
  const admitted = await call({ query: "{ users(first: 10) { id name } }" });
  assert.equal(admitted.status, 200);
  // The next unit is over quota, named as quota, not complexity.
  const over = await call({ query: "{ me { id } }" });
  assert.equal(over.status, 429);
  assert.equal(codeOf(over), "QUOTA_EXCEEDED");
  assert.equal(calls(), 1);
  assert.equal(gateway.tenantQuota("default")?.used, 3);
});

test("admin surface reports graphql counters", async () => {
  const { gateway, call } = makeGateway({ maxComplexity: 5 });
  await call({ query: "{ a }" });
  await call({ query: "{ users(first: 50) { id } }" });
  const res = await gateway.handle({
    method: "GET",
    path: "/admin/graphql",
    headers: { "x-admin-key": "test-admin-key" },
  });
  assert.equal(res.status, 200);
  const body = JSON.parse(res.body as string) as {
    graphql: { prefix: string; admitted: number; rejected: number }[];
  };
  assert.equal(body.graphql[0]?.prefix, "/graphql");
  assert.equal(body.graphql[0]?.admitted, 1);
  assert.equal(body.graphql[0]?.rejected, 1);
});
