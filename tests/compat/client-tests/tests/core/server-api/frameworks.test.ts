import { once } from "node:events";
import { createServer, type RequestListener } from "node:http";
import { createRequire, registerHooks } from "node:module";
import type { AddressInfo } from "node:net";
import { pathToFileURL } from "node:url";

import { betterAuth } from "better-auth";
import { createAuthEndpoint } from "better-auth/api";
import { expect } from "vitest";

import type * as AlibiFrameworks from "../../../../../../packages/frameworks/index.mjs";
import type * as AlibiNext from "../../../../../../packages/frameworks/next-js.mjs";
import type * as AlibiNode from "../../../../../../packages/frameworks/node.mjs";
import type * as AlibiSolid from "../../../../../../packages/frameworks/solid-start.mjs";
import type * as AlibiSvelte from "../../../../../../packages/frameworks/svelte-kit.mjs";
import type * as AlibiTanstack from "../../../../../../packages/frameworks/tanstack-start.mjs";
import { authProfilePath } from "../../../support/profiles";
import { compatScenario, type ScenarioContext } from "../../../support/scenario";

const frameworkPackage = new URL("../../../../../../packages/frameworks/", import.meta.url);
const requireClient = createRequire(import.meta.url);
const requireFrameworks = createRequire(new URL("package.json", frameworkPackage));
const profile = "framework-next";
const path = authProfilePath(profile);

function registerFrameworkModules(modules: ReadonlyMap<string, string>) {
  return registerHooks({
    resolve(specifier, context, next) {
      const stub = modules.get(specifier);
      if (stub !== undefined) {
        return { url: `data:text/javascript,${encodeURIComponent(stub)}`, shortCircuit: true };
      }
      if (
        context.parentURL?.startsWith(frameworkPackage.href) &&
        (specifier === "better-auth/cookies" || specifier === "better-call/node")
      ) {
        return { url: pathToFileURL(requireClient.resolve(specifier)).href, shortCircuit: true };
      }
      return next(specifier, context);
    },
  });
}

async function frameworkModule<Module>(subpath = ""): Promise<Module> {
  return requireFrameworks(`@alibi-auth/frameworks${subpath}`) as Module;
}

async function throughNode<T>(listener: RequestListener, observe: (port: number) => Promise<T>) {
  const server = createServer(listener);
  const listening = once(server, "listening");
  server.listen(0, "127.0.0.1");
  try {
    await listening;
    return await observe((server.address() as AddressInfo).port);
  } finally {
    const closed = once(server, "close");
    server.close();
    server.closeAllConnections();
    await closed;
  }
}

type SessionBody = { session: { token: string }; needsRefresh?: boolean };
type HostReceipt = { headersReads: number; cookiesReads: number; writes: string[] };
type CallReceipt = { body: SessionBody | null; cookies: string[] };

async function control(ctx: ScenarioContext, action: string, input: object): Promise<Response> {
  const response = await fetch(`${ctx.baseURL}/__test/framework-next/${action}`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify(input),
  });
  expect(response.status).toBe(200);
  return response;
}

compatScenario(
  "Next.js session dispatch honors server component, action, and HTTP context",
  async (ctx) => {
    const actor = ctx.actor("next-session", profile);
    const signup = await actor.fetch(`${ctx.baseURL}${path}/sign-up/email`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        email: ctx.uniqueEmail("next-session"),
        name: "Framework Session",
        password: "framework-fixture-password",
      }),
    });
    expect(signup.status).toBe(200);
    const { token } = (await signup.json()) as { token: string };
    const sessionCookie = signup.headers
      .getSetCookie()
      .find((entry) => entry.startsWith("better-auth.session_token="));
    expect(sessionCookie).toBeDefined();
    const cookie = sessionCookie!.split(";", 1)[0]!;
    const expiry = async () => (await (await control(ctx, "state", { token })).json()) as number;
    const originalExpiry = await expiry();
    expect(originalExpiry).toBeGreaterThan(Date.now());

    const refreshState = await (await control(ctx, "refresh-state", { cookie })).json();
    expect(refreshState).toEqual({
      initial: false,
      suppressed: false,
      nested: { override: null, needsRefresh: true },
      restored: true,
      resumed: true,
      outside: true,
    });
    expect(await expiry()).toBe(originalExpiry);

    const hostKey = "alibi.compat.framework-candidate.next-headers";
    const scopeSymbol = Symbol.for(hostKey);
    let mode = "";
    let host: HostReceipt;
    Object.defineProperty(globalThis, scopeSymbol, {
      configurable: true,
      value: {
        async headers() {
          host.headersReads++;
          if (mode === "unavailable") throw new Error("headers unavailable");
          return new Headers(
            mode === "action"
              ? { RSC: "1", "next-action": "fixture-action" }
              : mode === "component"
                ? { RSC: "1" }
                : {},
          );
        },
        async cookies() {
          host.cookiesReads++;
          return { set: (name: string) => host.writes.push(name) };
        },
      },
    });
    const loader = registerFrameworkModules(
      new Map([
        [
          "next/headers.js",
          `const host = () => globalThis[Symbol.for(${JSON.stringify(hostKey)})];
     export const headers = () => host().headers();
     export const cookies = () => host().cookies();`,
        ],
      ]),
    );
    try {
      const reference = ctx.implementation === "typescript";
      const { toNextJsHandler } = reference
        ? await import("better-auth/next-js")
        : await frameworkModule<typeof AlibiNext>("/next-js");
      const invoke = async (requestMode: string) => {
        if (reference) {
          return (await (
            await control(ctx, "call", { cookie, mode: requestMode })
          ).json()) as CallReceipt & {
            host: HostReceipt;
          };
        }
        const { withFrameworkCookies } = await frameworkModule<typeof AlibiFrameworks>();
        const { nextCookies } = await frameworkModule<typeof AlibiNext>("/next-js");
        mode = requestMode;
        host = { headersReads: 0, cookiesReads: 0, writes: [] };
        const dispatch = withFrameworkCookies(
          async (call: { path: string; cookie: string }, options) => {
            const result = (await (
              await control(ctx, "dispatch", { cookie: call.cookie, ...options })
            ).json()) as CallReceipt;
            const headers = new Headers();
            for (const entry of result.cookies) headers.append("set-cookie", entry);
            return Response.json(result.body, { headers });
          },
          [nextCookies()],
        );
        const response = await dispatch({ path: "/get-session", cookie });
        return {
          body: (await response.json()) as SessionBody | null,
          cookies: response.headers.getSetCookie().map((entry) => entry.split("=", 1)[0]),
          host,
        };
      };

      const logical = [];
      for (const requestMode of ["component", "action", "ordinary", "unavailable"]) {
        const result = await invoke(requestMode);
        expect(result.body?.session.token).toBe(token);
        expect(result.body?.needsRefresh).toBe(requestMode !== "component");
        expect(result.host).toEqual({ headersReads: 1, cookiesReads: 0, writes: [] });
        expect(result.cookies).toEqual([]);
        expect(await expiry()).toBe(originalExpiry);
        logical.push({
          context: requestMode,
          needsRefresh: result.body!.needsRefresh,
          host: result.host,
        });
      }

      const handlers = toNextJsHandler((request: Request) => actor.fetch(request));
      const route = (method: "GET" | "POST") =>
        handlers[method](
          new Request(`${ctx.baseURL}${path}/get-session`, {
            method,
            headers: { cookie, RSC: "1" },
          }),
        );
      const get = await route("GET");
      expect(get.status).toBe(200);
      expect(((await get.json()) as SessionBody).needsRefresh).toBe(true);
      expect(get.headers.getSetCookie()).toEqual([]);
      expect(await expiry()).toBe(originalExpiry);

      const post = await route("POST");
      expect(post.status).toBe(200);
      const renewed = (await post.json()) as SessionBody;
      expect(renewed.session.token).toBe(token);
      expect(renewed).not.toHaveProperty("needsRefresh");
      const cookies = post.headers.getSetCookie().map((entry) => entry.split("=", 1)[0]);
      expect(cookies).toContain("better-auth.session_token");
      expect(cookies).not.toContain("__better-auth-cookie-store");
      expect(await expiry()).toBeGreaterThan(originalExpiry);
      return {
        logical,
        routes: { read: get.status, refresh: post.status, cookies, persisted: true },
      };
    } finally {
      loader.deregister();
      delete (globalThis as Record<symbol, unknown>)[scopeSymbol];
    }
  },
);

const firstCookie = "first=value; Max-Age=120; Path=/nested; Secure; HttpOnly; SameSite=Lax";
const cookieExpiry = new Date(Date.now() + 30 * 24 * 60 * 60 * 1000);
cookieExpiry.setMilliseconds(0);
const secondCookie = `second=other; Expires=${cookieExpiry.toUTCString()}`;
const fixtureCookies = [firstCookie, secondCookie];

function cookieHeaders() {
  const headers = new Headers();
  for (const cookie of fixtureCookies) headers.append("set-cookie", cookie);
  return headers;
}

compatScenario(
  "Node, SolidStart, and SvelteKit adapters preserve requests, redirects, and cookies",
  async (ctx) => {
    const reference = ctx.implementation === "typescript";
    const loader = registerFrameworkModules(new Map());
    try {
      const node = reference
        ? await import("better-auth/node")
        : await frameworkModule<typeof AlibiNode>("/node");
      const solid = reference
        ? await import("better-auth/solid-start")
        : await frameworkModule<typeof AlibiSolid>("/solid-start");
      const svelte = reference
        ? ((await import("better-auth/svelte-kit")) as typeof AlibiSvelte)
        : await frameworkModule<typeof AlibiSvelte>("/svelte-kit");
      const calls: unknown[] = [];
      async function handler(request: Request) {
        const { pathname, search } = new URL(request.url);
        calls.push({
          method: request.method,
          path: pathname + search,
          header: request.headers.get("x-framework-test"),
          body: await request.text(),
        });
        const headers = cookieHeaders();
        headers.set("location", "/signed-in?continue=a%2Bb");
        return new Response(null, { status: 303, headers });
      }

      function observe(response: Response) {
        const result = {
          status: response.status,
          location: response.headers.get("location"),
          cookies: response.headers.getSetCookie(),
        };
        expect(result).toEqual({
          status: 303,
          location: "/signed-in?continue=a%2Bb",
          cookies: fixtureCookies,
        });
        return result;
      }

      const basePath = "/custom/auth";
      const origin = "http://framework.example.test";
      const request = (method: string, url = `${origin}${basePath}/enter?q=a%2Bb`) =>
        new Request(url, {
          method,
          headers: { "x-framework-test": "present" },
          ...(method !== "GET" && { body: `body:${method}` }),
        });
      const handlers = solid.toSolidStartHandler({ handler });
      const methods = ["GET", "POST", "PATCH", "PUT", "DELETE"] as const;
      expect(Object.keys(handlers)).toEqual(methods);
      for (const method of methods) observe(await handlers[method]({ request: request(method) }));
      expect(calls.splice(0)).toEqual(
        methods.map((method) => ({
          method,
          path: `${basePath}/enter?q=a%2Bb`,
          header: "present",
          body: method === "GET" ? "" : `body:${method}`,
        })),
      );

      const auth = { handler, options: { baseURL: origin, basePath } };
      const standalone = svelte.toSvelteKitHandler(auth);
      observe(await standalone({ request: request("POST") }));
      const resolution = [];
      for (const [url, building, route] of [
        [`${origin}${basePath}/enter?q=a%2Bb`, false, true],
        [`${origin}${basePath}/enter?q=a%2Bb`, true, false],
        [`${origin}${basePath}`, false, false],
        [`${origin}${basePath}-adjacent/enter`, false, false],
        [`http://elsewhere.example.test${basePath}/enter`, false, false],
      ] as const) {
        const event = { url: new URL(url), request: request("GET", url) };
        const response = await svelte.svelteKitHandler({
          auth,
          event,
          building,
          resolve(input) {
            expect(input).toBe(event);
            return new Response("fallback", { status: 418 });
          },
        });
        expect(response.status).toBe(route ? 303 : 418);
        if (route) observe(response);
        else expect(await response.text()).toBe("fallback");
        resolution.push(response.status);
      }
      expect(calls.splice(0)).toEqual([
        { method: "POST", path: `${basePath}/enter?q=a%2Bb`, header: "present", body: "body:POST" },
        { method: "GET", path: `${basePath}/enter?q=a%2Bb`, header: "present", body: "" },
      ]);

      const nodeHeaders = node.fromNodeHeaders({ "x-list": ["alpha", "beta"], absent: undefined });
      expect([...nodeHeaders]).toEqual([["x-list", "alpha, beta"]]);
      const response = await throughNode(node.toNodeHandler({ handler }), (port) =>
        ctx
          .actor("framework-node")
          .fetch(request("POST", `http://127.0.0.1:${port}${basePath}/enter?q=a%2Bb`), {
            redirect: "manual",
          }),
      );
      const nodeResponse = observe(response);
      expect(calls).toEqual([
        {
          method: "POST",
          path: `${basePath}/enter?q=a%2Bb`,
          header: "present",
          body: "body:POST",
        },
      ]);
      return {
        solid: methods,
        svelte: resolution,
        node: nodeResponse,
        headers: [...nodeHeaders],
      };
    } finally {
      loader.deregister();
    }
  },
);

compatScenario(
  "framework logical cookie stores receive all cookies and tolerate a blocked write",
  async (ctx) => {
    const reference = ctx.implementation === "typescript";
    const key = "alibi.compat.framework-cookies.host";
    const scopeSymbol = Symbol.for(key);
    const moduleSource = `const host = () => globalThis[Symbol.for(${JSON.stringify(key)})];
    export const setCookie = (...args) => host().set(...args);`;
    const loader = registerFrameworkModules(
      new Map([
        ["next/headers.js", `${moduleSource} export const cookies = () => ({ set: setCookie });`],
        ["@tanstack/react-start/server", moduleSource],
        ["@tanstack/solid-start/server", moduleSource],
      ]),
    );
    type Write = [name: string, value: string, options: AlibiFrameworks.CookieOptions];
    const attempted: Write[] = [];
    const written: string[] = [];
    function set(...args: Write) {
      attempted.push(args);
      if (args[0] === "first") throw new Error("framework response already started");
      written.push(args[0]);
    }
    Object.defineProperty(globalThis, scopeSymbol, { configurable: true, value: { set } });
    try {
      const modes = ["next", "svelte", "react-start", "solid-start"] as const;
      const getEvent = () => ({ cookies: { set } });
      const cookieWrites = [];
      const node = reference
        ? await import("better-auth/node")
        : await frameworkModule<typeof AlibiNode>("/node");
      const observeHttp = (mode: string, handler: (request: Request) => Promise<Response>) =>
        throughNode(node.toNodeHandler({ handler }), (port) =>
          ctx.actor(mode).fetch(`http://127.0.0.1:${port}/api/auth/framework-cookie-fixture`, {
            headers: { host: "localhost:3000" },
          }),
        );
      for (const mode of modes) {
        attempted.length = 0;
        written.length = 0;
        if (reference) {
          const plugin =
            mode === "next"
              ? (await import("better-auth/next-js")).nextCookies()
              : mode === "svelte"
                ? (await import("better-auth/svelte-kit")).sveltekitCookies(getEvent as never)
                : mode === "react-start"
                  ? (await import("better-auth/tanstack-start")).tanstackStartCookies()
                  : (await import("better-auth/tanstack-start/solid")).tanstackStartCookies();
          const endpoint = createAuthEndpoint(
            "/framework-cookie-fixture",
            { method: "GET" },
            async (call) => {
              call.setCookie("first", "value", {
                maxAge: 120,
                path: "/nested",
                secure: true,
                httpOnly: true,
                sameSite: "lax",
              });
              call.setCookie("second", "other", { expires: cookieExpiry });
              return call.json({ ok: true });
            },
          );
          const auth = betterAuth({
            baseURL: "http://localhost:3000",
            secret: "framework-cookie-fixture-secret-with-32-characters",
            plugins: [
              { id: "fixture-cookie-publisher", endpoints: { publishFrameworkCookies: endpoint } },
              plugin,
            ],
          });
          const physical = await observeHttp(mode, (request) => auth.handler(request));
          expect(physical.status, mode).toBe(200);
          expect(physical.headers.getSetCookie().map((entry) => entry.split("=", 1)[0])).toEqual([
            "first",
            "second",
          ]);
          expect(attempted).toEqual([]);
          const value = await auth.api.publishFrameworkCookies({ returnHeaders: true });
          expect(value.response).toEqual({ ok: true });
          expect(value.headers.getSetCookie().map((entry) => entry.split("=", 1)[0])).toEqual([
            "first",
            "second",
          ]);
        } else {
          const plugin =
            mode === "next"
              ? (await frameworkModule<typeof AlibiNext>("/next-js")).nextCookies({
                  loadHeaders: async () => ({
                    headers: () => new Headers(),
                    cookies: () => ({ set }),
                  }),
                })
              : mode === "svelte"
                ? (await frameworkModule<typeof AlibiSvelte>("/svelte-kit")).sveltekitCookies(
                    getEvent,
                  )
                : (
                    await frameworkModule<typeof AlibiTanstack>(
                      mode === "react-start" ? "/tanstack-start" : "/tanstack-start/solid",
                    )
                  ).tanstackStartCookies();
          const { withFrameworkCookies } = await frameworkModule<typeof AlibiFrameworks>();
          const call = withFrameworkCookies(
            () => Response.json({ ok: true }, { headers: cookieHeaders() }),
            [plugin],
          );
          const physical = await observeHttp(mode, () => call({ transport: "http" }));
          expect(physical.headers.getSetCookie()).toEqual(fixtureCookies);
          expect(attempted).toEqual([]);
          const response = await call({ transport: "direct" });
          expect(response.headers.getSetCookie()).toEqual(fixtureCookies);
          expect(await response.json()).toEqual({ ok: true });
        }
        expect(attempted).toEqual([
          [
            "first",
            "value",
            { maxAge: 120, path: "/nested", secure: true, httpOnly: true, sameSite: "lax" },
          ],
          [
            "second",
            "other",
            {
              expires: cookieExpiry,
              path: mode === "svelte" ? "/" : undefined,
            },
          ],
        ]);
        expect(written).toEqual(["second"]);
        cookieWrites.push({ mode, attempted: [...attempted], written: [...written] });
      }
      return cookieWrites;
    } finally {
      loader.deregister();
      delete (globalThis as Record<symbol, unknown>)[scopeSymbol];
    }
  },
);
