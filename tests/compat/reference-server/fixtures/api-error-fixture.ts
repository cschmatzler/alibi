import { isAPIError } from "@better-auth/core/utils/is-api-error";
import { betterAuth, type BetterAuthOptions } from "better-auth";
import { APIError, createAuthEndpoint, createAuthMiddleware } from "better-auth/api";
import { z } from "zod";

export function apiErrorFixture(base: BetterAuthOptions) {
  const profiles = new Map<string, ReturnType<typeof betterAuth>>();
  const events: unknown[] = [];
  const errors: unknown[] = [];
  for (const mode of ["masked", "throw", "observer-rejection"]) {
    profiles.set(
      mode,
      betterAuth({
        ...base,
        basePath: `/__test/profiles/api-error-${mode}/api/auth`,
        onAPIError: {
          throw: mode === "throw",
          async onError(error, context) {
            await Promise.resolve();
            if (!(error instanceof Error)) throw new Error("Expected a fixture error");
            errors.push({
              message: error.message,
              status: isAPIError(error) ? error.statusCode : null,
              code: isAPIError(error) ? (error.body?.code ?? null) : null,
              basePath: context.options.basePath,
            });
            if (mode === "observer-rejection") throw new Error("Error observer rejected");
          },
        },
        hooks: {
          before: createAuthMiddleware(async (ctx) => {
            if (ctx.path === "/fixture-failure" && ctx.body?.kind === "before-coded") {
              throw new APIError("CONFLICT", {
                code: "APPLICATION_BEFORE_DENIED",
                message: "Application before hook rejected",
              });
            }
          }),
        },
        plugins: [
          ...(base.plugins ?? []),
          {
            id: "application-failure",
            endpoints: {
              fixtureFailure: createAuthEndpoint(
                "/fixture-failure",
                { method: "POST", body: z.object({ kind: z.enum(["ordinary", "coded"]) }) },
                async (ctx) => {
                  events.push({
                    path: ctx.path,
                    method: ctx.request!.method,
                    marker: ctx.headers!.get("x-error-marker"),
                  });
                  if (ctx.body.kind === "coded") {
                    throw new APIError("FORBIDDEN", {
                      code: "APPLICATION_DENIED",
                      message: "Application handler rejected",
                    });
                  }
                  throw new Error("Application handler failed");
                },
              ),
            },
          },
        ],
      }),
    );
  }
  return {
    async handle(request: Request) {
      if (new URL(request.url).pathname !== "/__test/api-error/invoke") return null;
      const { mode, kind, marker } = await request.json();
      events.length = 0;
      errors.length = 0;
      const nested = new Request(
        `${base.baseURL}/__test/profiles/api-error-${mode}/api/auth/fixture-failure`,
        {
          method: kind === "method-miss" ? "GET" : "POST",
          headers: {
            "content-type": "application/json",
            origin: String(base.baseURL),
            "x-error-marker": marker,
          },
          body:
            kind === "method-miss"
              ? undefined
              : kind === "invalid-json"
                ? "{"
                : JSON.stringify({ kind }),
        },
      );
      try {
        const response = await profiles.get(mode)!.handler(nested);
        const text = await response.text();
        let body: unknown = text;
        try {
          body = JSON.parse(text);
        } catch {}
        return Response.json({
          outcome: "returned",
          status: response.status,
          body,
          headers: {
            "content-type": response.headers.get("content-type"),
            "set-cookie": response.headers.getSetCookie(),
          },
          events,
          errors,
        });
      } catch (error: any) {
        return Response.json({
          outcome: "thrown",
          name: error.name,
          message: error.message,
          ...(error.body ? { body: error.body } : {}),
          events,
          errors,
        });
      }
    },
  };
}
