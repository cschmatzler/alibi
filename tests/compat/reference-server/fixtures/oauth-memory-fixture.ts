import { memoryAdapter } from "@better-auth/memory-adapter";
import { oauthProvider } from "@better-auth/oauth-provider";
import { betterAuth, type BetterAuthOptions } from "better-auth";

export function oauthMemoryFixture(base: BetterAuthOptions) {
  const path = "/__test/profiles/oauth-memory/api/auth";
  const auth = betterAuth({
    baseURL: base.baseURL,
    secret: base.secret,
    basePath: path,
    database: memoryAdapter({
      user: [],
      session: [],
      account: [],
      verification: [],
      oauthClient: [],
      oauthResource: [],
      oauthClientResource: [],
      oauthConsent: [],
      oauthClientAssertion: [],
      oauthAccessToken: [],
      oauthRefreshToken: [],
    }),
    emailAndPassword: { enabled: true },
    rateLimit: { enabled: false },
    plugins: [
      oauthProvider({
        loginPage: "/login",
        consentPage: "/consent",
        scopes: ["email", "offline_access"],
        allowDynamicClientRegistration: true,
        disableJwtPlugin: true,
      }),
    ],
  });
  return async (request: Request, pathname: string) => {
    if (pathname.startsWith(`${path}/`)) return auth.handler(request);
    if (pathname !== "/__test/oauth-memory/access-rows" || request.method !== "GET") return;
    const { adapter } = await auth.$context;
    const createdAt = new Date("2025-01-01T00:00:00Z");
    const expiresAt = new Date("2099-01-01T00:00:00Z");
    const token = "memory-fixture-access-row";
    const data = {
      token,
      clientId: "fixture-client",
      refreshId: "removed-parent",
      scopes: [],
      createdAt,
      expiresAt,
    };
    const child = await adapter.create<{ id: string }>({ model: "oauthAccessToken", data });
    const parentAbsent = !(await adapter.findOne({
      model: "oauthRefreshToken",
      where: [{ field: "id", value: data.refreshId }],
    }));
    let read: { refreshId: string } | null;
    try {
      read = await adapter.findOne<{ refreshId: string }>({
        model: "oauthAccessToken",
        where: [{ field: "id", value: child.id }],
      });
    } finally {
      await adapter.delete({
        model: "oauthAccessToken",
        where: [{ field: "id", value: child.id }],
      });
    }
    const after = await adapter.findOne({
      model: "oauthAccessToken",
      where: [{ field: "id", value: child.id }],
    });
    return Response.json({
      parentAbsent,
      childRefreshId: read?.refreshId,
      beforeCleanup: read !== null,
      afterCleanup: after !== null,
    });
  };
}
