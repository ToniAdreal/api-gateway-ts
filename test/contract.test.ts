import assert from "node:assert/strict";
import { test } from "node:test";
import {
  ApiGateway,
  ContractConfigError,
  GatewayConfigError,
  generateOpenApi,
  resolveContract,
  validateContract,
  type GatewayResponse,
  type RouteParameter,
  type UpstreamRequest,
} from "../src/gateway.js";

const PARAMETERS: RouteParameter[] = [
  {
    name: "limit",
    in: "query",
    description: "Page size.",
    schema: { type: "integer", minimum: 1, maximum: 100, default: 20 },
  },
  { name: "cursor", in: "query", schema: { type: "string", minLength: 4 } },
  {
    name: "sort",
    in: "query",
    schema: { type: "string", enum: ["newest", "oldest"] },
  },
  { name: "tag", in: "query", schema: { type: "array", items: { type: "string" }, maxItems: 3 } },
  { name: "ratio", in: "query", schema: { type: "number", minimum: 0, maximum: 1 } },
  { name: "verbose", in: "query", schema: { type: "boolean" } },
  {
    name: "x-tenant-region",
    in: "header",
    required: true,
    schema: { type: "string", enum: ["eu", "us"] },
  },
  {
    name: "x-feature-flags",
    in: "header",
    schema: { type: "array", items: { type: "string", pattern: "^[a-z-]+$" } },
  },
];

function makeGateway(
  overrides: { parameters?: RouteParameter[]; strict?: boolean; capacity?: number } = {},
) {
  const calls: UpstreamRequest[] = [];
  const gateway = new ApiGateway({
    routes: [
      {
        prefix: "/items",
        upstream: "items",
        methods: ["GET"],
        parameters: overrides.parameters ?? PARAMETERS,
        ...(overrides.strict !== undefined
          ? { strictQueryParameters: overrides.strict }
          : {}),
        rateLimit: { capacity: overrides.capacity ?? 100, refillPerSecond: 100 },
      },
      { prefix: "/plain", upstream: "items" },
    ],
    upstreams: {
      items: (req) => {
        calls.push(req);
        return { status: 200, body: JSON.stringify({ ok: true }) };
      },
    },
    adminKey: "admin-key-0001",
    openApi: { title: "Items API", version: "1.0.0" },
  });
  gateway.addKey({ apiKey: "test-key-0001", allowedPrefixes: ["*"] });
  return { gateway, calls };
}

function get(
  gateway: ApiGateway,
  path: string,
  headers: Record<string, string> = {},
): Promise<GatewayResponse> {
  return gateway.handle({
    method: "GET",
    path,
    headers: { "x-api-key": "test-key-0001", "x-tenant-region": "eu", ...headers },
  });
}

interface ContractErrorBody {
  error: {
    code: string;
    violations: {
      path: string;
      keyword: string;
      message: string;
      parameter: { name: string; in: string };
    }[];
  };
}

function violationsOf(res: GatewayResponse) {
  return (JSON.parse(res.body as string) as ContractErrorBody).error.violations;
}

test("valid parameters are coerced, defaulted, and handed to the upstream", async () => {
  const { gateway, calls } = makeGateway();
  const res = await get(
    gateway,
    "/items?limit=5&sort=newest&tag=a&tag=b&ratio=0.25&verbose=true",
    { "x-feature-flags": "beta-ui, new-checkout" },
  );
  assert.equal(res.status, 200);
  assert.deepEqual(calls[0]!.parameters, {
    query: { limit: 5, sort: "newest", tag: ["a", "b"], ratio: 0.25, verbose: true },
    header: { "x-tenant-region": "eu", "x-feature-flags": ["beta-ui", "new-checkout"] },
  });

  const defaulted = await get(gateway, "/items");
  assert.equal(defaulted.status, 200);
  assert.deepEqual(calls[1]!.parameters!.query, { limit: 20 });
});

test("missing required header and bad enum are named 422 violations, upstream untouched", async () => {
  const { gateway, calls } = makeGateway();
  const res = await gateway.handle({
    method: "GET",
    path: "/items?sort=random",
    headers: { "x-api-key": "test-key-0001" },
  });
  assert.equal(res.status, 422);
  assert.equal((JSON.parse(res.body as string) as ContractErrorBody).error.code, "CONTRACT_VIOLATION");
  const violations = violationsOf(res);
  assert.ok(
    violations.some(
      (v) => v.path === "$.header.x-tenant-region" && v.keyword === "required",
    ),
  );
  assert.ok(
    violations.some(
      (v) =>
        v.path === "$.query.sort" &&
        v.keyword === "enum" &&
        v.parameter.name === "sort" &&
        v.parameter.in === "query",
    ),
  );
  assert.equal(calls.length, 0);
});

test("coercion is strict: loose integer, boolean, and number spellings fail", async () => {
  const { gateway, calls } = makeGateway();
  for (const path of [
    "/items?limit=01",
    "/items?limit=1e3",
    "/items?limit=%201",
    "/items?limit=",
    "/items?verbose=yes",
    "/items?verbose=1",
    "/items?ratio=.5",
    "/items?ratio=NaN",
    "/items?limit=9007199254740993",
  ]) {
    const res = await get(gateway, path);
    assert.equal(res.status, 422, path);
    assert.equal(violationsOf(res)[0]!.keyword, "type", path);
  }
  assert.equal(calls.length, 0);
  // Canonical spellings of the same values pass.
  assert.equal((await get(gateway, "/items?limit=1&ratio=0.5&verbose=false")).status, 200);
});

test("schema bounds apply after coercion (minimum, maximum, minLength, maxItems)", async () => {
  const { gateway } = makeGateway();
  const cases: [string, string][] = [
    ["/items?limit=0", "minimum"],
    ["/items?limit=101", "maximum"],
    ["/items?cursor=abc", "minLength"],
    ["/items?tag=a&tag=b&tag=c&tag=d", "maxItems"],
    ["/items?ratio=1.5", "maximum"],
  ];
  for (const [path, keyword] of cases) {
    const res = await get(gateway, path);
    assert.equal(res.status, 422, path);
    assert.ok(violationsOf(res).some((v) => v.keyword === keyword), path);
  }
});

test("a repeated scalar parameter is a multipleValues violation, not first-wins", async () => {
  const { gateway, calls } = makeGateway();
  const res = await get(gateway, "/items?limit=5&limit=6");
  assert.equal(res.status, 422);
  assert.equal(violationsOf(res)[0]!.keyword, "multipleValues");
  assert.equal(calls.length, 0);
});

test("array item violations carry the item index", async () => {
  const { gateway } = makeGateway({
    parameters: [
      { name: "id", in: "query", schema: { type: "array", items: { type: "integer" } } },
    ],
  });
  const res = await get(gateway, "/items?id=1&id=x&id=3");
  assert.equal(res.status, 422);
  assert.deepEqual(
    violationsOf(res).map((v) => [v.path, v.keyword]),
    [["$.query.id[1]", "type"]],
  );
});

test("strict query mode rejects undeclared parameters; default mode ignores them", async () => {
  const strict = makeGateway({ strict: true });
  const rejected = await get(strict.gateway, "/items?limit=5&utm_source=ad");
  assert.equal(rejected.status, 422);
  assert.ok(
    violationsOf(rejected).some(
      (v) => v.keyword === "unknownParameter" && v.parameter.name === "utm_source",
    ),
  );
  assert.equal(strict.calls.length, 0);

  const lax = makeGateway();
  assert.equal((await get(lax.gateway, "/items?utm_source=ad")).status, 200);
});

test("contract rejections consume no rate-limit token and meter by principal and route", async () => {
  const { gateway } = makeGateway({ capacity: 1 });
  assert.equal((await get(gateway, "/items?limit=0")).status, 422);
  // The single token is still there for the first valid request.
  assert.equal((await get(gateway, "/items")).status, 200);
  assert.equal((await get(gateway, "/items")).status, 429);

  const usage = gateway.allUsage()[0]!;
  assert.equal(usage.contractViolations, 1);
  assert.deepEqual(gateway.contractStats(), [
    {
      route: "/items",
      parameters: PARAMETERS.map((p) => ({
        name: p.name,
        in: p.in,
        required: p.required ?? false,
      })),
      strictQueryParameters: false,
      checked: 3,
      accepted: 2,
      rejected: 1,
      violations: 1,
    },
  ]);
  assert.ok(
    gateway.usageLog().some((entry) => entry.outcome === "contract_violation"),
  );
});

test("unauthenticated callers get 401, never a contract verdict", async () => {
  const { gateway } = makeGateway();
  const res = await gateway.handle({ method: "GET", path: "/items?limit=0" });
  assert.equal(res.status, 401);
  assert.equal(gateway.contractStats()[0]!.checked, 0);
});

test("admin /admin/contracts exposes the counters", async () => {
  const { gateway } = makeGateway();
  await get(gateway, "/items");
  const res = await gateway.handle({
    method: "GET",
    path: "/admin/contracts",
    headers: { "x-admin-key": "admin-key-0001" },
  });
  assert.equal(res.status, 200);
  const body = JSON.parse(res.body as string) as {
    contracts: { route: string; checked: number; accepted: number }[];
  };
  assert.equal(body.contracts[0]!.route, "/items");
  assert.equal(body.contracts[0]!.checked, 1);
  assert.equal(body.contracts[0]!.accepted, 1);
});

test("the generated OpenAPI document declares the enforced parameters", async () => {
  const { gateway } = makeGateway({ strict: true });
  const doc = gateway.openApiDocument() as {
    paths: Record<
      string,
      Record<
        string,
        {
          parameters: Record<string, unknown>[];
          responses: Record<string, { description: string }>;
        }
      >
    >;
  };
  const operation = doc.paths["/items"]!["get"]!;
  const byName = new Map(operation.parameters.map((p) => [p["name"] as string, p]));
  assert.deepEqual(byName.get("limit"), {
    name: "limit",
    in: "query",
    required: false,
    description: "Page size.",
    schema: { type: "integer", minimum: 1, maximum: 100, default: 20 },
  });
  assert.equal(byName.get("x-tenant-region")!["required"], true);
  assert.equal(byName.get("tag")!["style"], "form");
  assert.equal(byName.get("tag")!["explode"], true);
  assert.equal(byName.get("x-feature-flags")!["style"], "simple");
  assert.match(operation.responses["422"]!.description, /CONTRACT_VIOLATION/);
  // Routes without a contract declare no parameters and no 422.
  const plain = doc.paths["/plain"]!["get"]!;
  assert.equal(plain.parameters, undefined);
  assert.equal(plain.responses["422"], undefined);
});

test("generateOpenApi validates parameter declarations standalone", () => {
  assert.throws(
    () =>
      generateOpenApi(
        [
          {
            prefix: "/x",
            parameters: [{ name: "a", in: "query", schema: { type: "object" } }],
          },
        ],
        { title: "T", version: "1" },
      ),
    /cannot be coerced/,
  );
});

test("malformed declarations fail closed at construction", () => {
  const bad: [RouteParameter[], RegExp][] = [
    [[{ name: "a", in: "query", schema: {} }], /exactly one type/],
    [[{ name: "a", in: "query", schema: { type: ["string", "null"] } }], /exactly one type/],
    [[{ name: "a", in: "query", schema: { type: "null" } }], /cannot be coerced/],
    [[{ name: "a", in: "query", schema: { type: "array" } }], /items schema/],
    [
      [
        { name: "a", in: "query", schema: { type: "string" } },
        { name: "a", in: "query", schema: { type: "string" } },
      ],
      /duplicate query parameter/,
    ],
    [[{ name: "x-api-key", in: "header", schema: { type: "string" } }], /owned by the gateway/],
    [[{ name: "bad name", in: "query", schema: { type: "string" } }], /must match/],
    [
      [{ name: "a", in: "query", required: true, schema: { type: "integer", default: 3 } }],
      /required parameter cannot declare a default/,
    ],
    [
      [{ name: "a", in: "query", schema: { type: "integer", minimum: 5, default: 3 } }],
      /does not satisfy its schema/,
    ],
    [
      [{ name: "a", in: "query", schema: { type: "integer", enum: [1, "two"] } }],
      /enum value/,
    ],
    [
      [{ name: "a", in: "query", schema: { type: "string", properties: {} } }],
      /does not apply/,
    ],
  ];
  for (const [parameters, pattern] of bad) {
    assert.throws(() => makeGateway({ parameters }), GatewayConfigError, String(pattern));
    assert.throws(() => makeGateway({ parameters }), pattern);
  }
  // A typo'd key and a path parameter are refused too (cast past the types).
  assert.throws(
    () =>
      makeGateway({
        parameters: [
          { name: "a", in: "query", requird: true, schema: { type: "string" } },
        ] as unknown as RouteParameter[],
      }),
    /unsupported parameter key/,
  );
  assert.throws(
    () =>
      makeGateway({
        parameters: [
          { name: "id", in: "path", schema: { type: "string" } },
        ] as unknown as RouteParameter[],
      }),
    /not declarable/,
  );
});

test("resolveContract clones schemas: later mutation changes neither enforcement nor spec", async () => {
  const parameters: RouteParameter[] = [
    { name: "limit", in: "query", schema: { type: "integer", maximum: 10 } },
  ];
  const { gateway } = makeGateway({ parameters });
  parameters[0]!.schema.maximum = 1000;
  assert.equal((await get(gateway, "/items?limit=50")).status, 422);
  const doc = gateway.openApiDocument() as {
    paths: Record<string, Record<string, { parameters: { schema: { maximum: number } }[] }>>;
  };
  assert.equal(doc.paths["/items"]!["get"]!.parameters[0]!.schema.maximum, 10);
});

test("validateContract is usable standalone and reports defaults", () => {
  const contract = resolveContract(PARAMETERS, true, "route /items")!;
  const verdict = validateContract(contract, "limit=3&extra=1", {
    "x-tenant-region": "us",
  });
  assert.equal(verdict.values.query["limit"], 3);
  assert.deepEqual(
    verdict.violations.map((v) => v.keyword),
    ["unknownParameter"],
  );
  assert.throws(
    () => resolveContract([{ name: "a", in: "query", schema: { type: "object" } }], undefined, "r"),
    ContractConfigError,
  );
  assert.equal(resolveContract(undefined, undefined, "r"), undefined);
  assert.deepEqual(resolveContract(undefined, true, "r"), {
    parameters: [],
    strictQueryParameters: true,
  });
});

test("header names match case-insensitively and deprecated parameters still validate", async () => {
  const { gateway, calls } = makeGateway({
    parameters: [
      {
        name: "X-Legacy-Mode",
        in: "header",
        deprecated: true,
        schema: { type: "string", enum: ["on", "off"] },
      },
    ],
  });
  const ok = await get(gateway, "/items", { "x-legacy-mode": "on" });
  assert.equal(ok.status, 200);
  assert.deepEqual(calls[0]!.parameters!.header, { "X-Legacy-Mode": "on" });
  assert.equal(
    (await get(gateway, "/items", { "X-LEGACY-MODE": "maybe" })).status,
    422,
  );
  const doc = gateway.openApiDocument() as {
    paths: Record<string, Record<string, { parameters: Record<string, unknown>[] }>>;
  };
  assert.equal(doc.paths["/items"]!["get"]!.parameters[0]!["deprecated"], true);
});
