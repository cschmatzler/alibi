import { apiKey } from "@better-auth/api-key";
import { isTest } from "@better-auth/core/env";
import { expo } from "@better-auth/expo";
import { memoryAdapter } from "@better-auth/memory-adapter";
import { passkey } from "@better-auth/passkey";
import { betterAuth, type BetterAuthOptions, type BetterAuthPlugin } from "better-auth";
import { createAuthEndpoint, createAuthMiddleware } from "better-auth/api";
import { jwt, openAPI } from "better-auth/plugins";

import matrix from "../../fixtures/startup-diagnostics.json" with { type: "json" };

async function observeResponse(response: Response) {
  if (response.headers.get("content-type")?.startsWith("text/html")) {
    return {
      reference: (await response.text()).includes("<title>Scalar API Reference</title>"),
      before: response.headers.get("x-reference-before"),
      after: response.headers.get("x-reference-after"),
    };
  }
  return response.ok ? response.json() : null;
}

export async function startupDiagnosticsFixture(base: BetterAuthOptions) {
  const results = [];
  for (const {
    label,
    plugins,
    trustedProxies,
    requests = [],
    methodRequests = [],
    refreshStore,
    baseURLPath,
    secretOverride,
    managedVersion,
    middlewares,
    keys,
    directKeys = [],
    documentPaths = [],
    publishedPluginsOrder,
    jwtJwksPath,
    openApiPath,
    inspectParamKeys,
  } of matrix) {
    const logs: { level: string; message: string }[] = [];
    const middlewareHits: unknown[] = [];
    const referenceHookPhases: string[] = [];
    const configured = plugins.map((routes, index): BetterAuthPlugin => {
      const owner = `plugin${index + 1}`;
      const capture = (params: object = {}) => ({
        params,
        ...(inspectParamKeys && { paramKeys: Object.keys(params) }),
      });
      const endpoints = Object.fromEntries(
        routes.map(([path, method], routeIndex) => {
          const options = { method: method as "GET" | "POST" | "DELETE" | "PATCH" | "*" };
          const respond = async (call: { params?: object }) => ({
            owner,
            ...capture(call.params),
          });
          return [
            keys?.[index]?.[routeIndex] ?? `${owner}Operation${routeIndex}`,
            path === null
              ? createAuthEndpoint(options, respond)
              : createAuthEndpoint(path!, options, respond),
          ];
        }),
      );
      return {
        id: owner,
        endpoints,
        middlewares: middlewares?.[index]?.map((pattern) => ({
          path: pattern,
          middleware: createAuthMiddleware(async ({ params }) => {
            middlewareHits.push({ owner, pattern, ...capture(params) });
          }),
        })),
      };
    });
    if (publishedPluginsOrder) {
      const published = [passkey(), expo(), apiKey(), jwt({ jwks: { jwksPath: jwtJwksPath } })];
      if (publishedPluginsOrder === "before") configured.unshift(...published);
      else configured.push(...published);
    }
    if (openApiPath) configured.unshift(openAPI({ path: openApiPath }));
    const auth = betterAuth({
      baseURL: baseURLPath ? `${base.baseURL}${baseURLPath}` : base.baseURL,
      ...(baseURLPath ? { basePath: "/ignored-auth-mount" } : {}),
      secret: managedVersion === undefined ? (secretOverride ?? base.secret) : base.secret,
      ...(managedVersion === undefined
        ? {}
        : { secrets: [{ version: managedVersion, value: secretOverride! }] }),
      rateLimit: { enabled: false },
      ...(refreshStore === "database" ? { database: memoryAdapter({}) } : {}),
      ...(refreshStore === "secondary"
        ? { secondaryStorage: { get: () => null, set: () => {}, delete: () => {} } }
        : {}),
      ...(refreshStore ? { session: { cookieCache: { enabled: true, refreshCache: true } } } : {}),
      advanced: { disableOriginCheck: false, ipAddress: { trustedProxies } },
      plugins: documentPaths.length ? [...configured, openAPI()] : configured,
      ...(openApiPath
        ? {
            hooks: {
              before: createAuthMiddleware(async (ctx) => {
                if (ctx.path === openApiPath) {
                  referenceHookPhases.push("before");
                  ctx.setHeader("x-reference-before", "yes");
                }
              }),
              after: createAuthMiddleware(async (ctx) => {
                if (ctx.path === openApiPath) {
                  referenceHookPhases.push("after");
                  ctx.setHeader("x-reference-after", "yes");
                }
              }),
            },
          }
        : {}),
      logger: {
        log(level, message) {
          if (
            message.startsWith("Endpoint path conflicts detected!") ||
            message.startsWith("Ignoring invalid `advanced.ipAddress.trustedProxies`") ||
            message.startsWith("[better-auth] `session.cookieCache.refreshCache`") ||
            message.startsWith("[better-auth] Warning: your BETTER_AUTH_SECRET") ||
            message.startsWith("[better-auth] Warning: the current secret")
          ) {
            logs.push({ level, message });
          }
        },
      },
    });
    await auth.$context;
    const mount = baseURLPath ?? "/api/auth";
    const status = await auth.handler(new Request(`${base.baseURL}${mount}/ok`)).then(
      (response) => response.status,
      (error: unknown) => {
        if (
          error instanceof Error &&
          error.message === "unsupported group repetition across segments"
        )
          return "invalid-route-pattern";
        throw error;
      },
    );
    const routed = [];
    for (const [method, path] of [...requests.map((path) => ["GET", path]), ...methodRequests]) {
      const response = await auth.handler(
        new Request(`${base.baseURL}${mount}${path}`, { method }),
      );
      routed.push({ status: response.status, body: await observeResponse(response) });
    }
    const api = auth.api as unknown as Record<
      string,
      (options?: { headers: Headers }) => Promise<unknown>
    >;
    const direct = [];
    for (const key of directKeys) {
      try {
        const body = await api[key]!({ headers: new Headers() });
        direct.push({ key, body: body instanceof Response ? await observeResponse(body) : body });
      } catch (error) {
        const status = (error as { statusCode?: number }).statusCode;
        if (typeof status !== "number") throw error;
        direct.push({ key, status });
      }
    }
    const documented: string[] = [];
    if (documentPaths.length) {
      const { paths } = (await api.generateOpenAPISchema!()) as { paths: Record<string, unknown> };
      documented.push(...documentPaths.filter((path) => Object.hasOwn(paths, path)));
    }
    results.push({
      label,
      status,
      logs,
      routed,
      middlewareHits,
      direct,
      documented,
      referenceHookPhases,
    });
  }
  return Response.json({ testMode: isTest(), cases: results });
}
