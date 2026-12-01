import { expect } from "vitest";

import { assertExactJsonModel } from "../../../support/assurance/exact-json";
import { compatScenario } from "../../../support/scenario";

for (const transport of ["direct", "http", "http-hooks"] as const) {
  const physical = transport === "http-hooks";
  const name = physical
    ? "HTTP request and response hooks have OpenTelemetry spans outside endpoint dispatch"
    : `${transport} endpoints and logical hooks honor OpenTelemetry configuration`;
  compatScenario(name, async (ctx) => {
    const app = {
      name: "app request",
      scope: "application",
      version: null,
      parent: null,
      attributes: {},
    };
    const route = {
      "http.route": "/get-session",
      "better_auth.operation_id": "getSession",
    };
    function authSpan(
      name: string,
      parent: string,
      attributes: Record<string, string | number> = route,
    ) {
      return { name, scope: "better-auth", version: "1.7.29", parent, attributes };
    }
    const expected = [
      {
        result: null,
        completed: [
          ...(physical ? ["onRequest trace-fixture"] : []),
          "hook before /get-session user",
          "handler /get-session",
          "hook after /get-session plugin:trace-fixture",
          "GET /get-session",
          ...(physical ? ["onResponse trace-fixture"] : []),
          "app request",
        ],
        spans: [
          app,
          authSpan("GET /get-session", "app request"),
          authSpan("handler /get-session", "GET /get-session"),
          authSpan("hook after /get-session plugin:trace-fixture", "GET /get-session", {
            ...route,
            "better_auth.hook.type": "after",
            "better_auth.context": "plugin:trace-fixture",
          }),
          authSpan("hook before /get-session user", "GET /get-session", {
            ...route,
            "better_auth.hook.type": "before",
            "better_auth.context": "user",
          }),
          ...(physical
            ? [
                authSpan("onRequest trace-fixture", "app request", {
                  "better_auth.hook.type": "onRequest",
                  "better_auth.context": "plugin:trace-fixture",
                }),
                authSpan("onResponse trace-fixture", "app request", {
                  "better_auth.hook.type": "onResponse",
                  "better_auth.context": "plugin:trace-fixture",
                  "http.response.status_code": 200,
                }),
              ]
            : []),
        ],
      },
      { result: null, completed: ["app request"], spans: [app] },
    ];
    return assertExactJsonModel(expected, async () => {
      const response = await ctx
        .actor()
        .fetch(`${ctx.baseURL}/api/auth/__test/instrumentation?transport=${transport}`);
      expect(response.status).toBe(200);
      return response;
    });
  });
}

compatScenario(
  "HTTP route middleware runs before endpoint dispatch and records its own spans",
  async (ctx) => {
    const app = {
      name: "app request",
      scope: "application",
      version: null,
      parent: null,
      attributes: {},
    };
    const authSpan = (name: string, parent: string, attributes: Record<string, string>) => ({
      name,
      scope: "better-auth",
      version: "1.7.29",
      parent,
      attributes,
    });
    const calls: { path: string; params: Record<string, string> }[] = [
      { path: "/**", params: { _: "get-session" } },
      { path: "/:endpoint", params: { endpoint: "get-session" } },
      { path: "/get-session", params: {} },
    ];
    const route = { "http.route": "/get-session", "better_auth.operation_id": "getSession" };
    const endpoint = authSpan("GET /get-session", app.name, route);
    const handler = authSpan("handler /get-session", endpoint.name, route);
    const before = authSpan("hook before /get-session user", endpoint.name, {
      ...route,
      "better_auth.hook.type": "before",
      "better_auth.context": "user",
    });
    const after = authSpan("hook after /get-session plugin:trace-fixture", endpoint.name, {
      ...route,
      "better_auth.hook.type": "after",
      "better_auth.context": "plugin:trace-fixture",
    });
    const middleware = calls.map(({ path }) =>
      authSpan(`middleware ${path} trace-fixture`, app.name, {
        "http.route": path,
        "better_auth.hook.type": "middleware",
        "better_auth.context": "plugin:trace-fixture",
      }),
    );
    for (const [mode, count, status] of [
      ["", 3, 200],
      ["-stop", 2, 202],
      ["-direct", 0, 200],
      ["-missing", 0, 404],
    ] as const) {
      const result = {
        status,
        body: status === 202 ? { from: "middleware" } : null,
        calls: calls.slice(0, count),
      };
      const routeSpans = status === 200 ? [endpoint, handler, after, before] : [];
      const finished = status === 200 ? [before, handler, after, endpoint] : [];
      const matched = middleware.slice(0, count);
      await assertExactJsonModel(
        [
          {
            result,
            completed: [...matched, ...finished, app].map(({ name }) => name),
            spans: [app, ...routeSpans, ...matched],
          },
          { result, completed: [app.name], spans: [app] },
        ],
        async () => {
          const response = await ctx
            .actor()
            .fetch(
              `${ctx.baseURL}/api/auth/__test/instrumentation?transport=http-middleware${mode}`,
            );
          expect(response.status).toBe(200);
          return response;
        },
      );
    }
  },
);

compatScenario("OpenTelemetry records endpoint hook errors and redirects", async (ctx) => {
  const cases = [
    {
      transport: "before-api-error",
      status: 400,
      type: "APIError",
      message: "trace fixture rejected",
    },
    { transport: "before-ordinary", status: 500, type: "Error", message: "trace fixture error" },
    { transport: "before-redirect", status: 302, location: "/done" },
    { transport: "before-redirect-boundary", status: 300 },
  ];
  for (const { transport, status, type, message, location = null } of cases) {
    const app = {
      name: "app request",
      scope: "application",
      version: null,
      parent: null,
      attributes: {},
      status: { kind: "unset", message: null },
      exceptions: [],
    };
    const route = {
      "http.route": "/get-session",
      "better_auth.operation_id": "getSession",
      ...(type ? {} : { "http.response.status_code": status }),
    };
    const outcome = {
      scope: "better-auth",
      version: "1.7.29",
      status: type ? { kind: "error", message } : { kind: "ok", message: null },
      exceptions: type ? [{ "exception.type": type, "exception.message": message }] : [],
    };
    const endpoint = {
      ...outcome,
      name: "GET /get-session",
      parent: app.name,
      attributes: route,
    };
    const hook = {
      ...outcome,
      name: "hook before /get-session user",
      parent: endpoint.name,
      attributes: { ...route, "better_auth.hook.type": "before", "better_auth.context": "user" },
    };
    const result = { status, location };
    await assertExactJsonModel(
      [
        { result, completed: [hook.name, endpoint.name, app.name], spans: [app, endpoint, hook] },
        { result, completed: [app.name], spans: [app] },
      ],
      async () => {
        const response = await ctx
          .actor()
          .fetch(`${ctx.baseURL}/api/auth/__test/instrumentation?transport=${transport}`);
        expect(response.status).toBe(200);
        return response;
      },
    );
  }
});

for (const afterCommit of [false, true]) {
  const name = afterCommit
    ? "user write observers export database spans after committing the transaction"
    : "user create and update hooks export database spans under the owning plugin";
  compatScenario(name, async (ctx) => {
    const result = {
      created: afterCommit ? "Original user" : "From hook",
      updated: "Updated",
      stored: "Updated",
    };
    const app = {
      name: "app request",
      scope: "application",
      version: null,
      parent: null,
      attributes: {},
    };
    const hookSpan = (phase: string) => ({
      name: `db ${phase} user`,
      scope: "better-auth",
      version: "1.7.29",
      parent: "app request",
      attributes: {
        "db.collection.name": "user",
        "better_auth.hook.type": phase,
        "better_auth.context": "plugin:trace-fixture",
      },
    });
    const operationSpan = (operation: string) => ({
      name: `db ${operation} user`,
      scope: "better-auth",
      version: "1.7.29",
      parent: "app request",
      attributes: { "db.collection.name": "user", "db.operation.name": operation },
    });
    const expected = [
      {
        result,
        completed: afterCommit
          ? [
              "db create user",
              "db update user",
              "db findOne user",
              "db create.after user",
              "db update.after user",
              app.name,
            ]
          : [
              "db create.before user",
              "db create user",
              "db update.before user",
              "db update user",
              "db findOne user",
              app.name,
            ],
        spans: [
          app,
          operationSpan("create"),
          hookSpan(afterCommit ? "create.after" : "create.before"),
          operationSpan("findOne"),
          operationSpan("update"),
          hookSpan(afterCommit ? "update.after" : "update.before"),
        ],
      },
      { result, completed: [app.name], spans: [app] },
    ];
    return assertExactJsonModel(expected, async () => {
      const response = await ctx
        .actor()
        .fetch(
          `${ctx.baseURL}/api/auth/__test/instrumentation?transport=${
            afterCommit ? "database-after-hooks" : "database-hooks"
          }`,
        );
      expect(response.status).toBe(200);
      return response;
    });
  });
}
