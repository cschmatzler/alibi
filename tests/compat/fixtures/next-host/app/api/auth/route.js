import { betterAuth } from "better-auth";
import { createAuthEndpoint } from "better-auth/api";
import { nextCookies as referenceCookies, toNextJsHandler as referenceHandler } from "better-auth/next-js";
import { withFrameworkCookies } from "../../../candidate/index.mjs";
import { nextCookies, toNextJsHandler } from "../../../candidate/next-js.mjs";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

const first = { path: "/", httpOnly: true, sameSite: "lax", maxAge: 120 };
const second = { path: "/app", secure: true };
const cookieHeaders = new Headers();
cookieHeaders.append("set-cookie", "first=value; Max-Age=120; Path=/; HttpOnly; SameSite=Lax");
cookieHeaders.append("set-cookie", "second=other; Path=/app; Secure");
const auth = betterAuth({
  secret: "local-framework-test-secret-at-least-thirty-two-characters",
  baseURL: "http://127.0.0.1:3000",
  plugins: [
    {
      id: "host-cookie-fixture",
      endpoints: {
        hostCookieProbe: createAuthEndpoint("/host-cookie-probe", { method: "GET" }, async (ctx) => {
          ctx.setCookie("first", "value", first);
          ctx.setCookie("second", "other", second);
          return ctx.json({ logical: true });
        }),
      },
    },
    referenceCookies(),
  ],
});

const dispatch = withFrameworkCookies(
  async () => Response.json({ logical: true }, { headers: cookieHeaders }),
  [nextCookies()],
);

async function route(request, variant, mode) {
  if (mode === "logical") {
    if (variant === "reference") {
      return Response.json(await auth.api.hostCookieProbe({ headers: request.headers }));
    }
    const response = await dispatch({ path: "/host-cookie-probe", transport: "logical" });
    return Response.json(await response.json());
  }
  const forward = variant === "reference" ? referenceHandler : toNextJsHandler;
  const handlers = forward({
    async handler(input) {
      const url = new URL(input.url);
      return new Response(null, {
        status: 307,
        headers: new Headers([
          ...cookieHeaders,
          ["location", `/finish?method=${input.method}&payload=${encodeURIComponent(await input.text())}&q=${url.searchParams.get("q")}`],
        ]),
      });
    },
  });
  return handlers[request.method](request);
}

export async function GET(request) {
  const { searchParams } = new URL(request.url);
  return route(request, searchParams.get("variant"), searchParams.get("mode"));
}

export async function POST(request) {
  return GET(request);
}
