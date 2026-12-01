import { setImmediate } from "node:timers/promises";

import { runWithTransaction } from "@better-auth/core/context";
import { isAPIError } from "@better-auth/core/utils/is-api-error";
import { memoryAdapter } from "@better-auth/memory-adapter";
import { SpanStatusCode, trace } from "@opentelemetry/api";
import { InMemorySpanExporter, SimpleSpanProcessor } from "@opentelemetry/sdk-trace-base";
import { NodeTracerProvider } from "@opentelemetry/sdk-trace-node";
import { betterAuth, type BetterAuthOptions } from "better-auth";
import { APIError, createAuthMiddleware } from "better-auth/api";

let observation: { exporter: InMemorySpanExporter; provider: NodeTracerProvider } | undefined;

export async function instrumentationFixture(options: BetterAuthOptions, transport: string | null) {
  const hasTransportHooks = transport === "http-hooks";
  const hasDatabaseHooks = transport === "database-hooks";
  const hasDatabaseAfterHooks = transport === "database-after-hooks";
  const hasRouteMiddleware = transport?.startsWith("http-middleware") ?? false;
  const beforeError =
    transport === "before-api-error" ||
    transport === "before-redirect" ||
    transport === "before-redirect-boundary" ||
    transport === "before-ordinary";
  if (!observation) {
    const exporter = new InMemorySpanExporter();
    const provider = new NodeTracerProvider({
      spanProcessors: [new SimpleSpanProcessor(exporter)],
    });
    provider.register();
    observation = { exporter, provider };
  }
  const { exporter, provider } = observation;
  const results = [];
  for (const enabled of [undefined, false]) {
    const calls: { path: string; params: unknown }[] = [];
    const auth = betterAuth({
      baseURL: options.baseURL,
      secret: options.secret,
      database: memoryAdapter({}),
      experimental: { instrumentation: { enabled } },
      hooks: {
        before: createAuthMiddleware(async (ctx) => {
          if (transport === "before-api-error") {
            throw new APIError(400, { message: "trace fixture rejected" });
          }
          if (transport === "before-redirect") throw ctx.redirect("/done");
          if (transport === "before-redirect-boundary") throw new APIError(300);
          if (transport === "before-ordinary") throw new Error("trace fixture error");
        }),
      },
      plugins: [
        {
          id: "trace-fixture",
          ...(hasTransportHooks
            ? {
                async onRequest() {},
                async onResponse() {},
              }
            : {}),
          ...(hasRouteMiddleware
            ? {
                middlewares: ["/get-session", "/:endpoint", "/**"].map((path) => ({
                  path,
                  middleware: createAuthMiddleware(async ({ params }) => {
                    calls.push({ path, params });
                    if (path === "/:endpoint" && transport === "http-middleware-stop") {
                      return Response.json({ from: "middleware" }, { status: 202 });
                    }
                  }),
                })),
              }
            : {}),
          ...(hasDatabaseHooks || hasDatabaseAfterHooks
            ? {
                init() {
                  return {
                    options: {
                      databaseHooks: {
                        user: hasDatabaseAfterHooks
                          ? { create: { async after() {} }, update: { async after() {} } }
                          : {
                              create: {
                                async before() {
                                  return { data: { name: "From hook" } };
                                },
                              },
                              update: { async before() {} },
                            },
                      },
                    },
                  };
                },
              }
            : {}),
          hooks: {
            after: [
              {
                matcher: ({ path }) => path === "/get-session",
                handler: createAuthMiddleware(async () => {}),
              },
            ],
          },
        },
      ],
    });
    // Let the pinned runtime resolve its optional OpenTelemetry peer.
    await auth.api.getSession({ headers: new Headers() }).catch((error: unknown) => {
      if (!beforeError) throw error;
    });
    await setImmediate();
    exporter.reset();
    const result = await trace
      .getTracer("application")
      .startActiveSpan("app request", async (span) => {
        try {
          if (hasDatabaseHooks || hasDatabaseAfterHooks) {
            const { adapter, internalAdapter } = await auth.$context;
            const exercise = async () => {
              const created = await internalAdapter.createUser({
                name: "Original user",
                email: "trace-hooks@example.test",
                emailVerified: false,
              });
              const updated = await internalAdapter.updateUser(created!.id, { name: "Updated" });
              const stored = await internalAdapter.findUserById(created!.id);
              return { created: created?.name, updated: updated?.name, stored: stored?.name };
            };
            return await (hasDatabaseAfterHooks
              ? runWithTransaction(adapter, exercise)
              : exercise());
          }
          if (hasRouteMiddleware) {
            if (transport === "http-middleware-direct") {
              return {
                status: 200,
                body: await auth.api.getSession({ headers: new Headers() }),
                calls,
              };
            }
            const route =
              transport === "http-middleware-missing" ? "/absent-route" : "/get-session";
            const response = await auth.handler(new Request(`${options.baseURL}/api/auth${route}`));
            const text = await response.text();
            return { status: response.status, body: text ? JSON.parse(text) : null, calls };
          }
          if (transport === "http" || hasTransportHooks) {
            const response = await auth.handler(
              new Request(`${options.baseURL}/api/auth/get-session`),
            );
            return response.json();
          }
          if (beforeError) {
            try {
              await auth.api.getSession({ headers: new Headers() });
            } catch (error) {
              if (isAPIError(error)) {
                return {
                  status: error.statusCode,
                  location: new Headers(error.headers).get("location"),
                };
              }
              if (transport === "before-ordinary" && error instanceof Error) {
                return { status: 500, location: null };
              }
              throw error;
            }
            throw new Error("The tracing fixture's before hook did not throw");
          }
          return await auth.api.getSession({ headers: new Headers() });
        } finally {
          span.end();
        }
      });
    await provider.forceFlush();
    const spans = exporter.getFinishedSpans();
    const names = new Map(spans.map((span) => [span.spanContext().spanId, span.name]));
    results.push({
      result,
      completed: spans.map((span) => span.name),
      spans: spans
        .map((span) => ({
          name: span.name,
          scope: span.instrumentationScope.name,
          version: span.instrumentationScope.version ?? null,
          parent: names.get(span.parentSpanContext?.spanId ?? "") ?? null,
          attributes: span.attributes,
          ...(beforeError
            ? {
                status: {
                  kind:
                    span.status.code === SpanStatusCode.OK
                      ? "ok"
                      : span.status.code === SpanStatusCode.ERROR
                        ? "error"
                        : "unset",
                  message: span.status.message ?? null,
                },
                exceptions: span.events
                  .filter((event) => event.name === "exception")
                  .map((event) => ({
                    "exception.type": event.attributes?.["exception.type"],
                    "exception.message": event.attributes?.["exception.message"],
                  })),
              }
            : {}),
        }))
        .sort((left, right) => {
          const a = left.name.toLowerCase();
          const b = right.name.toLowerCase();
          return a === b ? 0 : a < b ? -1 : 1;
        }),
    });
  }
  return Response.json(results);
}
