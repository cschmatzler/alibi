import { afterCookies } from "./cookies.mjs";

export function toSvelteKitHandler(auth) {
  return (event) => auth.handler(event.request);
}

export function isAuthPath(value, options) {
  const url = new URL(value);
  const baseURL = typeof options.baseURL === "string" ? options.baseURL : undefined;
  const base = new URL(`${baseURL || url.origin}${options.basePath || "/api/auth"}`);
  if (url.origin !== base.origin) return false;
  const path = base.pathname.endsWith("/") ? base.pathname : `${base.pathname}/`;
  return url.pathname.startsWith(path);
}

export async function svelteKitHandler({ auth, event, resolve, building }) {
  if (building || !isAuthPath(event.url.toString(), auth.options)) return resolve(event);
  return auth.handler(event.request);
}

export function sveltekitCookies(getRequestEvent) {
  return afterCookies(
    "sveltekit-cookies",
    () => {
      const event = getRequestEvent();
      if (event) return (name, value, options) => event.cookies.set(name, value, options);
    },
    "/",
  );
}
