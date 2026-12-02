import { betterAuth } from "better-auth";
import { createAuthEndpoint } from "better-auth/api";
import { withFrameworkCookies } from "../candidate/index.mjs";

const first = { path: "/", httpOnly: true, sameSite: "lax", maxAge: 120 };
const second = { path: "/app", secure: true };
const cookieHeaders = new Headers();
cookieHeaders.append("set-cookie", "first=value; Max-Age=120; Path=/; HttpOnly; SameSite=Lax");
cookieHeaders.append("set-cookie", "second=other; Path=/app; Secure");

export function logicalCookies(referenceCookies, candidateCookies) {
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
    [candidateCookies()],
  );
  return async ({ request }) => {
    const url = new URL(request.url);
    if (url.searchParams.get("variant") === "reference") {
      return Response.json(await auth.api.hostCookieProbe({ headers: request.headers }));
    }
    const response = await dispatch({ path: "/host-cookie-probe", transport: "logical" });
    return Response.json(await response.json());
  };
}

export async function forward(request) {
  const url = new URL(request.url);
  const headers = new Headers(cookieHeaders);
  headers.set("location", `/finish?method=${request.method}&payload=${encodeURIComponent(await request.text())}&q=${url.searchParams.get("q")}`);
  return new Response(null, { status: 307, headers });
}
