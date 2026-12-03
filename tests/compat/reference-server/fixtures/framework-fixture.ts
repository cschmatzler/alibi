import { AsyncLocalStorage } from "node:async_hooks";
import { registerHooks } from "node:module";

import { runWithRequestState } from "@better-auth/core/context";
import { memoryAdapter } from "@better-auth/memory-adapter";
import { betterAuth, type BetterAuthOptions } from "better-auth";
import { getShouldSkipSessionRefresh, setShouldSkipSessionRefresh } from "better-auth/api";
import { nextCookies } from "better-auth/next-js";

type NextScope = {
  mode: string;
  headersReads: number;
  cookiesReads: number;
  writes: string[];
};

function scope(mode: string): NextScope {
  return { mode, headersReads: 0, cookiesReads: 0, writes: [] };
}

const nextScope = new AsyncLocalStorage<NextScope>();
const hostModuleKey = "alibi.compat.framework-fixture.next-headers";
const hostModule = `
  const host = globalThis[Symbol.for(${JSON.stringify(hostModuleKey)})];
  export const headers = () => host.headers();
  export const cookies = () => host.cookies();
`;

Object.defineProperty(globalThis, Symbol.for(hostModuleKey), {
  value: {
    async headers() {
      const state = nextScope.getStore();
      if (!state) throw new Error("`headers` was called outside a request scope.");
      state.headersReads++;
      if (state.mode === "unavailable") {
        throw new Error("`headers` was called outside a request scope.");
      }
      if (state.mode === "action")
        return new Headers({ RSC: "1", "next-action": "fixture-action" });
      return new Headers(state.mode === "component" ? { RSC: "1" } : {});
    },
    async cookies() {
      const state = nextScope.getStore();
      if (!state) throw new Error("`cookies` was called outside a request scope.");
      state.cookiesReads++;
      return {
        set(name: string) {
          state.writes.push(name);
        },
      };
    },
  },
});

registerHooks({
  resolve(specifier, context, next) {
    return specifier === "next/headers.js"
      ? { url: `data:text/javascript,${encodeURIComponent(hostModule)}`, shortCircuit: true }
      : next(specifier, context);
  },
});

export function createFrameworkFixture(base: BetterAuthOptions) {
  const path = "/__test/profiles/framework-next/api/auth";
  const auth = betterAuth({
    baseURL: base.baseURL,
    basePath: path,
    secret: base.secret,
    database: memoryAdapter({ user: [], session: [], account: [], verification: [] }),
    emailAndPassword: { enabled: true },
    session: { deferSessionRefresh: true, expiresIn: 3600, updateAge: 0 },
    rateLimit: { enabled: false },
    plugins: [nextCookies()],
  });

  return {
    async control(request: Request, url: URL): Promise<Response | null> {
      if (url.pathname.startsWith(path + "/")) {
        const state = scope("component");
        const response = await nextScope.run(state, () => auth.handler(request));
        if (state.headersReads || state.cookiesReads) {
          throw new Error("A physical request accessed the Next.js header or cookie store");
        }
        return response;
      }
      if (request.method !== "POST") return null;
      if (url.pathname === "/__test/framework-next/state") {
        const { token } = (await request.json()) as { token: string };
        const { internalAdapter } = await auth.$context;
        const found = await internalAdapter.findSession(token);
        return Response.json(found?.session.expiresAt.getTime() ?? null);
      }
      if (url.pathname === "/__test/framework-next/refresh-state") {
        const { cookie } = (await request.json()) as { cookie: string };
        const needsRefresh = async () => {
          const result = await auth.api.getSession({ headers: new Headers({ cookie }) });
          return result && "needsRefresh" in result ? result.needsRefresh : null;
        };
        const result = await nextScope.run(scope("unavailable"), async () => {
          const inside = await runWithRequestState(new WeakMap(), async () => {
            const initial = await getShouldSkipSessionRefresh();
            await setShouldSkipSessionRefresh(true);
            const suppressed = await needsRefresh();
            const nested = await runWithRequestState(new WeakMap(), async () => {
              await setShouldSkipSessionRefresh(null);
              return {
                override: await getShouldSkipSessionRefresh(),
                needsRefresh: await needsRefresh(),
              };
            });
            const restored = await getShouldSkipSessionRefresh();
            await setShouldSkipSessionRefresh(false);
            return { initial, suppressed, nested, restored, resumed: await needsRefresh() };
          });
          return { ...inside, outside: await needsRefresh() };
        });
        return Response.json(result);
      }
      if (url.pathname !== "/__test/framework-next/call") return null;
      const { cookie, mode } = (await request.json()) as { cookie: string; mode: string };
      const state = scope(mode);
      const value = await nextScope.run(state, () =>
        auth.api.getSession({ headers: new Headers({ cookie }), returnHeaders: true }),
      );
      return Response.json({
        body: value.response,
        cookies: value.headers.getSetCookie().map((entry) => entry.split("=", 1)[0]),
        host: {
          headersReads: state.headersReads,
          cookiesReads: state.cookiesReads,
          writes: state.writes,
        },
      });
    },
  };
}
