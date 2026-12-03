import { responseCookies, warnIfCookiePluginNotLast, writeCookies } from "./cookies.mjs";
import { fetchHandler, routeHandlers } from "./handlers.mjs";

export function toNextJsHandler(auth) {
  const handler = fetchHandler(auth);
  return routeHandlers(async (request) => handler(request));
}

function cacheResolution(load) {
  let module;
  return () =>
    (module ??= Promise.resolve()
      .then(load)
      .catch((error) => {
        module = undefined;
        throw error;
      }));
}

const nextHeaders = cacheResolution(() => import("next/headers.js"));

export function nextCookies({ loadHeaders } = {}) {
  const load = loadHeaders ? cacheResolution(loadHeaders) : nextHeaders;
  const id = "next-cookies";
  let warned = false;
  return {
    id,
    async before(context) {
      if (context.call.path !== "/get-session") return;
      if (!warned) {
        warnIfCookiePluginNotLast(id, context);
        warned = true;
      }
      if (context.call.transport === "http") return;
      let headers;
      try {
        headers = await (await load()).headers();
      } catch {
        // A logical call may run outside a Next.js request scope.
        return;
      }
      if (headers.get("RSC") === "1" && !headers.get("next-action")) {
        context.suppressSessionRefresh = true;
      }
    },
    async after(context) {
      const raw = responseCookies(context);
      if (!raw) return;
      let cookieStore;
      try {
        cookieStore = await (await load()).cookies();
      } catch (error) {
        if (
          error instanceof Error &&
          (error.message.startsWith("`cookies` was called outside a request scope.") ||
            error.message.includes("Cannot find module"))
        )
          return;
        throw error;
      }
      writeCookies(raw, (name, value, options) => cookieStore.set(name, value, options));
    },
  };
}
