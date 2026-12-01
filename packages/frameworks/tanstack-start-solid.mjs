import { afterCookies } from "./cookies.mjs";

export function tanstackStartCookies({
  loadServer = () => import("@tanstack/solid-start/server"),
} = {}) {
  return afterCookies("tanstack-start-cookies-solid", async () => (await loadServer()).setCookie);
}
