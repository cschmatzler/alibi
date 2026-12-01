import { parseSetCookieHeader, toCookieOptions } from "better-auth/cookies";

export function warnIfCookiePluginNotLast(id, { plugins, logger }) {
  const index = plugins.findIndex((plugin) => plugin.id === id);
  if (index < 0 || !plugins.slice(index + 1).some((plugin) => plugin.after)) return;
  logger.warn(
    `[better-auth] Cookie integration plugin "${id}" should be placed last in the plugins array. ` +
      "Plugins with `hooks.after` running after it may set cookies that are not forwarded to the framework cookie store. " +
      "Move your cookie integration plugin to the end of the `plugins` array to avoid missing `Set-Cookie` headers.",
  );
}

export function responseCookies(context) {
  if (context.call.transport === "http") return undefined;
  return context.response?.headers.get("set-cookie") ?? undefined;
}

export function writeCookies(raw, setCookie, defaultPath) {
  for (const [name, attributes] of parseSetCookieHeader(raw)) {
    if (!name) continue;
    const options = toCookieOptions(attributes);
    if (defaultPath && !options.path) options.path = defaultPath;
    try {
      setCookie(name, attributes.value, options);
    } catch {
      // Frameworks disable writes in server components and after streaming.
    }
  }
}

export function afterCookies(id, getSetter, defaultPath) {
  let warned = false;
  return {
    id,
    async after(context) {
      if (!warned) {
        warnIfCookiePluginNotLast(id, context);
        warned = true;
      }
      const raw = responseCookies(context);
      if (!raw) return;
      const setter = await getSetter();
      if (setter) writeCookies(raw, setter, defaultPath);
    },
  };
}
