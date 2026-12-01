import { afterCookies } from "./cookies.mjs";

export function tanstackStartCookies({
  loadServer = () => import("@tanstack/react-start/server"),
} = {}) {
  return afterCookies("tanstack-start-cookies", async () => (await loadServer()).setCookie);
}
