import { setImmediate } from "node:timers/promises";

import { runWithTransaction } from "@better-auth/core/context";
import { memoryAdapter } from "@better-auth/memory-adapter";
import { trace } from "@opentelemetry/api";
import { InMemorySpanExporter, SimpleSpanProcessor } from "@opentelemetry/sdk-trace-base";
import { NodeTracerProvider } from "@opentelemetry/sdk-trace-node";
import { betterAuth, type BetterAuthOptions } from "better-auth";
import { createAuthMiddleware } from "better-auth/api";

let observation: { exporter: InMemorySpanExporter; provider: NodeTracerProvider } | undefined;

export async function instrumentationFixture(options: BetterAuthOptions, transport: string | null) {
  const hasTransportHooks = transport === "http-hooks";
  const hasDatabaseHooks = transport === "database-hooks";
  const hasDatabaseAfterHooks = transport === "database-after-hooks";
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
    const auth = betterAuth({
      baseURL: options.baseURL,
      secret: options.secret,
      database: memoryAdapter({}),
      experimental: { instrumentation: { enabled } },
      hooks: { before: createAuthMiddleware(async () => {}) },
      plugins: [
        {
          id: "trace-fixture",
          ...(hasTransportHooks
            ? {
                async onRequest() {},
                async onResponse() {},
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
    await auth.api.getSession({ headers: new Headers() });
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
          if (transport === "http" || hasTransportHooks) {
            const response = await auth.handler(
              new Request(`${options.baseURL}/api/auth/get-session`),
            );
            return response.json();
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
        }))
        .sort((left, right) => left.name.localeCompare(right.name, "en")),
    });
  }
  return Response.json(results);
}
