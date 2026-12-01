import { memoryAdapter } from "@better-auth/memory-adapter";
import { sso } from "@better-auth/sso";
import { betterAuth, type BetterAuthOptions } from "better-auth";

export function ssoMemoryFixture(base: BetterAuthOptions) {
  const path = "/__test/profiles/sso-memory/api/auth";
  const auth = betterAuth({
    baseURL: base.baseURL,
    secret: base.secret,
    basePath: path,
    database: memoryAdapter({
      user: [],
      session: [],
      account: [],
      verification: [],
      ssoProvider: [],
    }),
    emailAndPassword: { enabled: true },
    rateLimit: { enabled: false },
    plugins: [sso()],
  });
  return (request: Request, pathname: string) =>
    pathname.startsWith(`${path}/`) ? auth.handler(request) : undefined;
}
