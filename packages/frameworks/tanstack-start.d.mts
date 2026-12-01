import type { FrameworkCookiePlugin, SetCookie } from "./index.mjs";

export function tanstackStartCookies(options?: {
  loadServer?: () => Promise<{ setCookie: SetCookie }>;
}): FrameworkCookiePlugin;
