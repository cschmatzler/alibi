import { Cookie } from "tough-cookie";

export function projectResponseCookies(headers: readonly string[]) {
  const result: Record<string, ReturnType<typeof cookiePolicy>> = {};
  for (const raw of headers) {
    const cookie = Cookie.parse(raw);
    if (!cookie) {
      throw new Error("Unparseable Set-Cookie header");
    }
    // Last Set-Cookie for an identical scope wins, just as it does in the jar.
    result[`${cookie.key};${cookie.domain ?? ""};${cookie.path ?? "/"}`] = cookiePolicy(cookie);
  }
  return result;
}

function cookiePolicy(cookie: Cookie) {
  return {
    path: cookie.path ?? null,
    domain: cookie.domain ?? null,
    httpOnly: cookie.httpOnly,
    secure: cookie.secure,
    sameSite: cookie.sameSite ?? null,
    maxAge: cookie.maxAge ?? null,
    // RFC 6265: Max-Age takes precedence over Expires.
    expiresAt:
      cookie.maxAge === undefined && cookie.expires instanceof Date
        ? cookie.expires.toISOString()
        : null,
  };
}
