import assert from "node:assert/strict";
import { test } from "node:test";
import {
  ApiGateway,
  assertValidJsonSchema,
  GatewayConfigError,
  generateOpenApi,
  SchemaConfigError,
  validateAgainstSchema,
  type GatewayResponse,
  type JsonSchema,
  type UpstreamHandler,
  type UpstreamRequest,
} from "../src/gateway.js";

const ORDER_SCHEMA: JsonSchema = {
  type: "object",
  required: ["customerId", "items", "total"],
  additionalProperties: false,
  properties: {
    customerId: { type: "string", minLength: 3, pattern: "^cust_" },
    items: {
      type: "array",
      minItems: 1,
      items: {
        type: "object",
        required: ["sku", "qty"],
        additionalProperties: false,
        properties: {
          sku: { type: "string" },
          qty: { type: "integer", minimum: 1 },
        },
      },
    },
    total: { type: "number", minimum: 0 },
    currency: { type: "string", enum: ["USD", "EUR"] },
    note: { type: ["string", "null"], maxLength: 10 },
  },
};

const VALID_ORDER = {
  customerId: "cust_42",
  items: [{ sku: "sku-1", qty: 2 }],
  total: 19.99,
  currency: "USD",
};

function makeGateway(overrides: { schema?: JsonSchema; capacity?: number } = {}) {
  const calls: UpstreamRequest[] = [];
  const handler: UpstreamHandler = (req) => {
    calls.push(req);
    return { status: 201, body: JSON.stringify({ ok: true }) };
  };
  const gateway = new ApiGateway({
    routes: [
      {
        prefix: "/orders",
        upstream: "orders",
        methods: ["POST"],
        requestSchema: overrides.schema ?? ORDER_SCHEMA,
        summary: "Create an order",
        tags: ["orders"],
        responses: { "201": "Order created." },
        rateLimit: { capacity: overrides.capacity ?? 100, refillPerSecond: 100 },
      },
      { prefix: "/plain", upstream: "orders" },
    ],
    upstreams: { orders: handler },
    openApi: { title: "Orders API", version: "2.1.0" },
  });
  const key = gateway.addKey({ apiKey: "test-key-0001", allowedPrefixes: ["*"] });
  return { gateway, calls, key };
}

function post(gateway: ApiGateway, path: string, body: string): Promise<GatewayResponse> {
  return gateway.handle({
    method: "POST",
    path,
    headers: { "x-api-key": "test-key-0001" },
    body,
  });
}

interface SchemaErrorBody {
  error: {
    code: string;
    violations: { path: string; keyword: string; message: string }[];
  };
}

function violationsOf(res: GatewayResponse) {
  return (JSON.parse(res.body as string) as SchemaErrorBody).error.violations;
}

// ------------------------------------------------------- schema validator

test("validator accepts a fully valid value and reports no violations", () => {
  assert.deepEqual(validateAgainstSchema(VALID_ORDER, ORDER_SCHEMA), []);
  assert.deepEqual(validateAgainstSchema({ ...VALID_ORDER, note: null }, ORDER_SCHEMA), []);
});

test("validator names the field path for type, required, and bounds failures", () => {
  const violations = validateAgainstSchema(
    { customerId: "x", items: [{ sku: "s", qty: 0 }], total: -1, currency: "JPY" },
    ORDER_SCHEMA,
  );
  const byPath = new Map(violations.map((v) => [`${v.path}:${v.keyword}`, v]));
  assert.ok(byPath.has("$.customerId:minLength"));
  assert.ok(byPath.has("$.customerId:pattern"));
  assert.ok(byPath.has("$.items[0].qty:minimum"));
  assert.ok(byPath.has("$.total:minimum"));
  assert.ok(byPath.has("$.currency:enum"));
});

test("validator rejects missing required properties and unknown properties", () => {
  const missing = validateAgainstSchema({ items: [], total: 1 }, ORDER_SCHEMA);
  assert.ok(missing.some((v) => v.path === "$.customerId" && v.keyword === "required"));
  assert.ok(missing.some((v) => v.path === "$.items" && v.keyword === "minItems"));

  const unknown = validateAgainstSchema({ ...VALID_ORDER, coupon: "X" }, ORDER_SCHEMA);
  assert.deepEqual(
    unknown.map((v) => `${v.path}:${v.keyword}`),
    ["$.coupon:additionalProperties"],
  );
});

test("validator covers numeric, string, array, and object bounds", () => {
  const schema: JsonSchema = {
    type: "object",
    minProperties: 2,
    maxProperties: 3,
    properties: {
      price: { type: "number", maximum: 100, exclusiveMinimum: 0, multipleOf: 0.5 },
      code: { type: "string", maxLength: 4 },
      tags: { type: "array", maxItems: 2, items: { type: "string" } },
    },
  };
  const violations = validateAgainstSchema(
    { price: 100.3, code: "toolong", tags: ["a", 7, "c"], extra: 1 },
    schema,
  );
  const found = new Set(violations.map((v) => `${v.path}:${v.keyword}`));
  assert.ok(found.has("$.price:maximum"));
  assert.ok(found.has("$.price:multipleOf"));
  assert.ok(found.has("$.code:maxLength"));
  assert.ok(found.has("$.tags:maxItems"));
  assert.ok(found.has("$.tags[1]:type"));
  assert.ok(found.has("$:maxProperties"));
  // 0.3 is a multiple of 0.1 within float tolerance.
  assert.deepEqual(validateAgainstSchema(0.3, { type: "number", multipleOf: 0.1 }), []);
});

test("validator honors union types, integer strictness, and schema-form additionalProperties", () => {
  assert.deepEqual(validateAgainstSchema(null, { type: ["string", "null"] }), []);
  assert.equal(validateAgainstSchema(5, { type: ["string", "null"] })[0]?.keyword, "type");
  assert.equal(validateAgainstSchema(1.5, { type: "integer" })[0]?.keyword, "type");
  assert.deepEqual(validateAgainstSchema(2, { type: "number" }), []);

  const open: JsonSchema = {
    type: "object",
    properties: { id: { type: "string" } },
    additionalProperties: { type: "integer" },
  };
  assert.deepEqual(validateAgainstSchema({ id: "a", count: 3 }, open), []);
  assert.equal(
    validateAgainstSchema({ id: "a", count: "three" }, open)[0]?.path,
    "$.count",
  );
});

test("validator stops at a type mismatch instead of cascading", () => {
  const violations = validateAgainstSchema("not-an-object", ORDER_SCHEMA);
  assert.deepEqual(
    violations.map((v) => v.keyword),
    ["type"],
  );
});

test("schema self-validation fails closed on malformed declarations", () => {
  assert.throws(
    () => assertValidJsonSchema({ type: "object", bogusKeyword: true }),
    SchemaConfigError,
  );
  assert.throws(() => assertValidJsonSchema({ type: "date" }), SchemaConfigError);
  assert.throws(() => assertValidJsonSchema({ minimum: 5, maximum: 1 }), SchemaConfigError);
  assert.throws(() => assertValidJsonSchema({ pattern: "(" }), SchemaConfigError);
  assert.throws(() => assertValidJsonSchema({ enum: [] }), SchemaConfigError);
  assert.throws(
    () => assertValidJsonSchema({ required: ["a", "a"] }),
    SchemaConfigError,
  );
  const cyclic: JsonSchema = { type: "object" };
  cyclic.properties = { self: cyclic };
  assert.throws(() => assertValidJsonSchema(cyclic), SchemaConfigError);
});

// ------------------------------------------------------- gateway enforcement

test("a valid body is forwarded unchanged", async () => {
  const { gateway, calls } = makeGateway();
  const res = await post(gateway, "/orders", JSON.stringify(VALID_ORDER));
  assert.equal(res.status, 201);
  assert.equal(calls.length, 1);
  assert.equal(calls[0]?.body, JSON.stringify(VALID_ORDER));
});

test("every violation class is a 422 SCHEMA_VIOLATION and never reaches the upstream", async () => {
  const { gateway, calls, key } = makeGateway();
  const cases: { body: string; path: string; keyword: string }[] = [
    { body: JSON.stringify({ items: [{ sku: "s", qty: 1 }], total: 1 }), path: "$.customerId", keyword: "required" },
    { body: JSON.stringify({ ...VALID_ORDER, total: "19.99" }), path: "$.total", keyword: "type" },
    { body: JSON.stringify({ ...VALID_ORDER, total: -5 }), path: "$.total", keyword: "minimum" },
    { body: JSON.stringify({ ...VALID_ORDER, currency: "GBP" }), path: "$.currency", keyword: "enum" },
    { body: JSON.stringify({ ...VALID_ORDER, customerId: "bob" }), path: "$.customerId", keyword: "pattern" },
    { body: JSON.stringify({ ...VALID_ORDER, discount: 10 }), path: "$.discount", keyword: "additionalProperties" },
    { body: JSON.stringify({ ...VALID_ORDER, items: [{ sku: "s", qty: 0 }] }), path: "$.items[0].qty", keyword: "minimum" },
    { body: "{not json", path: "$", keyword: "json" },
    { body: "", path: "$", keyword: "json" },
  ];
  for (const c of cases) {
    const res = await post(gateway, "/orders", c.body);
    assert.equal(res.status, 422, c.body);
    const parsed = JSON.parse(res.body as string) as SchemaErrorBody;
    assert.equal(parsed.error.code, "SCHEMA_VIOLATION");
    assert.ok(
      parsed.error.violations.some((v) => v.path === c.path && v.keyword === c.keyword),
      `${c.body} -> ${JSON.stringify(parsed.error.violations)}`,
    );
  }
  assert.equal(calls.length, 0);
  assert.equal(gateway.usageFor(key.id)?.schemaViolations, cases.length);
  assert.equal(gateway.usageFor(key.id)?.proxied, 0);
  assert.ok(gateway.usageLog().every((e) => e.outcome === "schema_violation"));
});

test("schema rejections do not consume rate-limit tokens", async () => {
  const { gateway, calls } = makeGateway({ capacity: 1 });
  const bad = await post(gateway, "/orders", JSON.stringify({ total: -1 }));
  assert.equal(bad.status, 422);
  const good = await post(gateway, "/orders", JSON.stringify(VALID_ORDER));
  assert.equal(good.status, 201);
  assert.equal(calls.length, 1);
});

test("routes without a schema keep forwarding arbitrary bodies", async () => {
  const { gateway, calls } = makeGateway();
  const res = await post(gateway, "/plain/anything", "not json at all");
  assert.equal(res.status, 201);
  assert.equal(calls[0]?.body, "not json at all");
});

test("an invalid requestSchema fails closed at construction", () => {
  assert.throws(
    () =>
      new ApiGateway({
        routes: [
          {
            prefix: "/x",
            upstream: "u",
            requestSchema: { type: "object", unknownKeyword: 1 } as JsonSchema,
          },
        ],
        upstreams: { u: () => ({ status: 200 }) },
      }),
    GatewayConfigError,
  );
});

test("caller mutation of a schema after construction changes neither enforcement nor spec", async () => {
  const schema: JsonSchema = structuredClone(ORDER_SCHEMA);
  const { gateway } = makeGateway({ schema });
  schema.required = [...(schema.required ?? []), "evil"];
  const res = await post(gateway, "/orders", JSON.stringify(VALID_ORDER));
  assert.equal(res.status, 201);
  const doc = gateway.openApiDocument() as {
    paths: Record<string, Record<string, { requestBody: { content: Record<string, { schema: JsonSchema }> } }>>;
  };
  const emitted = doc.paths["/orders"]!["post"]!.requestBody.content["application/json"]!.schema;
  assert.deepEqual(emitted.required, ["customerId", "items", "total"]);
});

// ------------------------------------------------------- OpenAPI generation

test("generated document carries every route, method, and the API-key security scheme", () => {
  const { gateway } = makeGateway();
  const doc = gateway.openApiDocument() as {
    openapi: string;
    info: { title: string; version: string };
    paths: Record<string, Record<string, Record<string, unknown>>>;
    components: { securitySchemes: Record<string, Record<string, string>> };
    security: unknown[];
  };
  assert.equal(doc.openapi, "3.1.0");
  assert.deepEqual(doc.info, { title: "Orders API", version: "2.1.0" });
  assert.deepEqual(Object.keys(doc.paths).sort(), ["/orders", "/orders/{path}", "/plain", "/plain/{path}"]);
  assert.deepEqual(Object.keys(doc.paths["/orders"]!), ["post"]);
  assert.deepEqual(Object.keys(doc.paths["/plain"]!).sort(), [
    "delete",
    "get",
    "head",
    "options",
    "patch",
    "post",
    "put",
  ]);
  assert.deepEqual(doc.components.securitySchemes["ApiKeyAuth"], {
    type: "apiKey",
    in: "header",
    name: "x-api-key",
    description:
      "Gateway API key. Keys are stored only as SHA-256 hashes and bound to the route prefixes they may call.",
  });
  assert.deepEqual(doc.paths["/orders"]!["post"]!["security"], [{ ApiKeyAuth: [] }]);
  assert.deepEqual(doc.security, [{ ApiKeyAuth: [] }]);
});

test("requestBody schema in the spec is the enforced schema, verbatim", () => {
  const { gateway } = makeGateway();
  const doc = gateway.openApiDocument() as {
    paths: Record<string, Record<string, { requestBody?: { content: Record<string, { schema: JsonSchema }> } }>>;
  };
  const emitted = doc.paths["/orders"]!["post"]!.requestBody!.content["application/json"]!.schema;
  assert.deepEqual(emitted, ORDER_SCHEMA);
  assert.equal(doc.paths["/plain"]!["post"]!.requestBody, undefined);
});

test("spec error responses track route configuration", () => {
  const { gateway } = makeGateway();
  const doc = gateway.openApiDocument() as {
    paths: Record<string, Record<string, { responses: Record<string, { description: string }> }>>;
  };
  const orders = doc.paths["/orders"]!["post"]!.responses;
  assert.equal(orders["201"]?.description, "Order created.");
  assert.ok(orders["401"] && orders["403"] && orders["429"] && orders["502"]);
  assert.ok(orders["405"], "method allowlist route documents 405");
  assert.ok(orders["422"], "schema route documents 422");
  assert.equal(orders["503"], undefined);
  const plain = doc.paths["/plain"]!["post"]!.responses;
  assert.equal(plain["405"], undefined);
  assert.equal(plain["422"], undefined);
});

test("resilience routes document 503 and, with a timeout, 504", () => {
  const doc = generateOpenApi(
    [
      { prefix: "/a", upstream: "u", methods: ["GET"], resilience: { timeoutMs: 100 } },
      { prefix: "/b", upstream: "u", methods: ["GET"], resilience: {} },
    ],
    { title: "T", version: "1" },
  ) as { paths: Record<string, Record<string, { responses: Record<string, unknown> }>> };
  assert.ok(doc.paths["/a"]!["get"]!.responses["503"]);
  assert.ok(doc.paths["/a"]!["get"]!.responses["504"]);
  assert.ok(doc.paths["/b"]!["get"]!.responses["503"]);
  assert.equal(doc.paths["/b"]!["get"]!.responses["504"], undefined);
});

test("sub-path operations carry the path parameter; prefix operations do not", () => {
  const { gateway } = makeGateway();
  const doc = gateway.openApiDocument() as {
    paths: Record<string, Record<string, { parameters?: { name: string; in: string }[]; operationId: string }>>;
  };
  assert.equal(doc.paths["/orders"]!["post"]!.parameters, undefined);
  assert.deepEqual(
    doc.paths["/orders/{path}"]!["post"]!.parameters?.map((p) => `${p.in}:${p.name}`),
    ["path:path"],
  );
  const ids = Object.values(doc.paths).flatMap((ops) =>
    Object.values(ops).map((op) => op.operationId),
  );
  assert.equal(new Set(ids).size, ids.length, "operationIds are unique");
});

test("spec and enforcement move together when the schema changes", async () => {
  const strict: JsonSchema = {
    ...structuredClone(ORDER_SCHEMA),
    properties: {
      ...structuredClone(ORDER_SCHEMA.properties),
      total: { type: "number", minimum: 100 },
    },
  };
  const { gateway } = makeGateway({ schema: strict });
  const doc = gateway.openApiDocument() as {
    paths: Record<string, Record<string, { requestBody: { content: Record<string, { schema: JsonSchema }> } }>>;
  };
  assert.equal(
    doc.paths["/orders"]!["post"]!.requestBody.content["application/json"]!.schema.properties!["total"]!.minimum,
    100,
  );
  const res = await post(gateway, "/orders", JSON.stringify(VALID_ORDER));
  assert.equal(res.status, 422);
  assert.ok(violationsOf(res).some((v) => v.path === "$.total" && v.keyword === "minimum"));
});

test("GET /openapi.json serves the generated document without a key", async () => {
  const { gateway } = makeGateway();
  const res = await gateway.handle({ method: "GET", path: "/openapi.json" });
  assert.equal(res.status, 200);
  assert.deepEqual(JSON.parse(res.body as string), gateway.openApiDocument());
  assert.equal(gateway.usageLog().at(-1)?.outcome, "openapi");
});

test("the spec endpoint can be disabled and then falls through to auth", async () => {
  const gateway = new ApiGateway({
    routes: [{ prefix: "/api", upstream: "u" }],
    upstreams: { u: () => ({ status: 200 }) },
    openApi: { enabled: false },
  });
  const res = await gateway.handle({ method: "GET", path: "/openapi.json" });
  assert.equal(res.status, 401);
});

test("generateOpenApi rejects duplicate prefixes and invalid schemas", () => {
  assert.throws(
    () =>
      generateOpenApi(
        [
          { prefix: "/a" },
          { prefix: "/a" },
        ],
        { title: "T", version: "1" },
      ),
    SchemaConfigError,
  );
  assert.throws(
    () =>
      generateOpenApi(
        [{ prefix: "/a", requestSchema: { type: "object", nope: 1 } as JsonSchema }],
        { title: "T", version: "1" },
      ),
    SchemaConfigError,
  );
});
