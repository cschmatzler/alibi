import type { AuthHandler, FrameworkCookiePlugin, RouteHandlers, SetCookie } from "./index.mjs";

export function toNextJsHandler(auth: AuthHandler): RouteHandlers<Request>;
export function nextCookies(options?: {
  loadHeaders?: () => Promise<{
    headers(): Pick<Headers, "get"> | Promise<Pick<Headers, "get">>;
    cookies(): { set: SetCookie } | Promise<{ set: SetCookie }>;
  }>;
}): FrameworkCookiePlugin;
