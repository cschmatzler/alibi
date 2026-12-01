import { electron } from "@better-auth/electron";
import { betterAuth, type BetterAuthOptions } from "better-auth";

const path = "/__test/profiles/electron/api/auth";

export function electronFixture(options: BetterAuthOptions) {
  const auth = betterAuth({
    ...options,
    basePath: path,
    advanced: {
      ...options.advanced,
      database: { ...options.advanced?.database, defaultFindManyLimit: 1 },
    },
    socialProviders: { github: { clientId: "electron-client", clientSecret: "electron-secret" } },
    plugins: [electron()],
  });
  return (request: Request, pathname: string) =>
    pathname.startsWith(`${path}/`) ? auth.handler(request) : undefined;
}
