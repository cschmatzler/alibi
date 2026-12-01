import { getRequestEvent } from "$app/server";
import { betterAuth } from "better-auth";
import { createAuthEndpoint } from "better-auth/api";
import { sveltekitCookies as referenceCookies } from "better-auth/svelte-kit";
import { withFrameworkCookies } from "../../candidate/index.mjs";
import { sveltekitCookies } from "../../candidate/svelte-kit.mjs";

export const cookieHeaders = new Headers();
cookieHeaders.append("set-cookie", "first=value; Max-Age=120; Path=/; HttpOnly; SameSite=Lax");
cookieHeaders.append("set-cookie", "second=other; Secure");

export const auth = betterAuth({
  secret: "local-framework-test-secret-at-least-thirty-two-characters",
  baseURL: "http://127.0.0.1:3000",
  plugins: [
    {
      id: "host-cookie-fixture",
      endpoints: {
        hostCookieProbe: createAuthEndpoint("/host-cookie-probe", { method: "GET" }, async (ctx) => {
          ctx.setCookie("first", "value", { path: "/", httpOnly: true, sameSite: "lax", maxAge: 120 });
          ctx.setCookie("second", "other", { secure: true });
          return ctx.json({ logical: true });
        }),
      },
    },
    referenceCookies(getRequestEvent),
  ],
});

export const dispatch = withFrameworkCookies(
  async () => Response.json({ logical: true }, { headers: cookieHeaders }),
  [sveltekitCookies(getRequestEvent)],
);
