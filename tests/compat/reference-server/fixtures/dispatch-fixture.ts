import { type BetterAuthOptions, betterAuth } from "better-auth";
import { createAuthEndpoint, createAuthMiddleware } from "better-auth/api";

/** Actual router security policy with application hook observations. */
export function createDispatchFixture(base: BetterAuthOptions) {
  const events: { path: string; method: string }[] = [];
  const profiles = new Map<string, ReturnType<typeof betterAuth>>();
  const disabledPaths: Record<string, string[]> = {
    "disabled-email": ["/sign-in/email"],
    "disabled-template": ["/owned/:id"],
    "disabled-literal": ["/owned/item"],
    "disabled-root": ["/"],
  };

  for (const mode of [
    "default",
    "csrf-off",
    "origin-off",
    "origin-off-explicit-csrf",
    "origin-required",
    "origin-path",
    "trailing",
    "disabled-email",
    "disabled-template",
    "disabled-literal",
    "disabled-root",
  ] as const) {
    const name = `dispatch-${mode}`;
    profiles.set(
      `/__test/profiles/${name}/api/auth`,
      betterAuth({
        ...base,
        basePath: `/__test/profiles/${name}/api/auth`,
        advanced: {
          ...(mode === "csrf-off" ? { disableCSRFCheck: true } : {}),
          ...(mode === "origin-off" || mode === "origin-off-explicit-csrf"
            ? { disableOriginCheck: true }
            : {}),
          ...(mode === "origin-off-explicit-csrf" ? { disableCSRFCheck: false } : {}),
          ...(mode === "origin-required" ? { disableOriginCheck: false } : {}),
          ...(mode === "origin-path" ? { disableOriginCheck: ["/sign-in/"] } : {}),
          skipTrailingSlashes: mode === "trailing",
        },
        disabledPaths: disabledPaths[mode] ?? [],
        plugins: [
          {
            id: "dispatch-application",
            hooks: {
              before: [
                {
                  matcher: () => true,
                  handler: createAuthMiddleware(async (ctx) => {
                    events.push({
                      path: new URL(ctx.request!.url).pathname.slice(
                        `/__test/profiles/${name}/api/auth`.length,
                      ),
                      method: ctx.method ?? "GET",
                    });
                  }),
                },
              ],
            },
            endpoints: {
              formProbe: createAuthEndpoint(
                "/form-probe",
                {
                  method: "POST",
                  metadata: {
                    allowedMediaTypes: ["multipart/form-data", "application/x-www-form-urlencoded"],
                  },
                },
                async (ctx) => ctx.json({ payload: ctx.body }),
              ),
              owned: createAuthEndpoint("/owned/:id", { method: "GET" }, async (ctx) =>
                ctx.json({ id: ctx.params.id }),
              ),
              child: createAuthEndpoint(
                "/sign-in/child",
                { method: "POST", metadata: { allowedMediaTypes: [" Application/JSON "] } },
                async (ctx) => ctx.json({ payload: ctx.body }),
              ),
              peer: createAuthEndpoint(
                "/sign-in-peer",
                { method: "POST", metadata: { allowedMediaTypes: [" Application/JSON "] } },
                async (ctx) => ctx.json({ payload: ctx.body }),
              ),
            },
          },
        ],
      }),
    );
  }

  return {
    profiles,
    handle(request: Request) {
      if (new URL(request.url).pathname !== "/__test/dispatch-events") {
        return null;
      }
      return Response.json(events.splice(0));
    },
  };
}
