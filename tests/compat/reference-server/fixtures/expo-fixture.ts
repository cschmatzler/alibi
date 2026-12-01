import { expo } from "@better-auth/expo";
import { betterAuth, type BetterAuthOptions } from "better-auth";
import { createAuthEndpoint } from "better-auth/api";
import { z } from "zod";

const path = "/__test/profiles/expo/api/auth";
const testEndpoints = {
  id: "expo-fixture",
  endpoints: {
    origin: createAuthEndpoint("/expo-origin-probe", { method: "GET" }, async (ctx) =>
      ctx.json({ origin: ctx.headers?.get("origin") ?? null }),
    ),
    sso: createAuthEndpoint(
      "/sign-in/sso",
      { method: "POST", body: z.object({ url: z.string() }) },
      async (ctx) => ctx.json({ url: ctx.body.url, redirect: true }),
    ),
    callback: createAuthEndpoint(
      "/callback-expo-fixture",
      { method: "GET", query: z.object({ target: z.string() }) },
      async (ctx) => {
        ctx.setHeader("Set-Cookie", "fixture-session=cookie-value; Path=/; HttpOnly");
        throw ctx.redirect(ctx.query.target);
      },
    ),
  },
};

export function expoFixtures(options: BetterAuthOptions) {
  const make = (disabled: boolean) =>
    betterAuth({
      ...options,
      basePath: disabled ? path.replace("/expo/", "/expo-disabled/") : path,
      socialProviders: { github: { clientId: "expo-client", clientSecret: "expo-secret" } },
      trustedOrigins: ["https://expo-idp.test", "nativeapp://"],
      plugins: [expo({ disableOriginOverride: disabled }), testEndpoints],
    });
  const active = make(false);
  const disabled = make(true);
  return (request: Request, pathname: string) => {
    if (pathname.startsWith(`${path}/`)) return active.handler(request);
    if (pathname.startsWith(`${path.replace("/expo/", "/expo-disabled/")}/`)) {
      return disabled.handler(request);
    }
    return undefined;
  };
}
