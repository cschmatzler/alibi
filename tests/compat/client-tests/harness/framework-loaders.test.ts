import { createRequire, registerHooks } from "node:module";
import { pathToFileURL } from "node:url";

import { betterAuth } from "better-auth";
import { expect, test } from "vitest";

import { withFrameworkCookies } from "../../../../packages/frameworks/index.mjs";
import type * as AlibiNext from "../../../../packages/frameworks/next-js.mjs";
import type * as AlibiSolid from "../../../../packages/frameworks/solid-start.mjs";

const localRequire = createRequire(import.meta.url);
const frameworkPackage = new URL("../../../../packages/frameworks/", import.meta.url);
const frameworkRequire = createRequire(new URL("package.json", frameworkPackage));

function resolveFrameworkCookies() {
  return pathToFileURL(localRequire.resolve("better-auth/cookies")).href;
}

test("Next.js and SolidStart route wrappers resolve the current handler on every call", async () => {
  const hook = registerHooks({
    resolve(specifier, context, next) {
      if (
        specifier === "better-auth/cookies" &&
        context.parentURL?.startsWith(frameworkPackage.href)
      ) {
        return { url: resolveFrameworkCookies(), shortCircuit: true };
      }
      return next(specifier, context);
    },
  });
  try {
    const pinnedNext = await import("better-auth/next-js");
    const pinnedSolid = await import("better-auth/solid-start");
    const next = frameworkRequire("@alibi-auth/frameworks/next-js") as typeof AlibiNext;
    const solid = frameworkRequire("@alibi-auth/frameworks/solid-start") as typeof AlibiSolid;
    for (const [nextFactory, solidFactory] of [
      [pinnedNext.toNextJsHandler, pinnedSolid.toSolidStartHandler],
      [next.toNextJsHandler, solid.toSolidStartHandler],
    ] as const) {
      const callback = async (request: Request) => new Response(`callback ${request.method}`);
      const owner: typeof callback & {
        handler?: (request: Request) => Promise<Response>;
      } = callback;
      const nextRoutes = nextFactory(callback);
      const solidRoutes = solidFactory(callback);
      const request = new Request("https://example.test/api/auth/ping");
      const invoke = async () => [
        await (await nextRoutes.GET(request)).text(),
        await (await solidRoutes.GET({ request })).text(),
      ];
      expect(await invoke()).toEqual(["callback GET", "callback GET"]);
      owner.handler = async function (this: unknown, request) {
        expect(this).toBe(owner);
        return new Response(`handler ${request.method}`);
      };
      expect(await invoke()).toEqual(["handler GET", "handler GET"]);
      delete owner.handler;
      expect(await invoke()).toEqual(["callback GET", "callback GET"]);
    }
  } finally {
    hook.deregister();
  }
});

test("Next.js retries a failed module resolution and propagates a failing header lookup", async () => {
  const host = globalThis as Record<symbol, unknown>;
  let mode: "ordinary" | "unavailable" | "lookup-error" = "ordinary";
  let reads = 0;
  let pinnedLoads = 0;
  let alibiLoads = 0;
  const headers = () => {
    reads++;
    if (mode === "unavailable") throw new Error("request scope is unavailable");
    const result = new Headers();
    if (mode === "lookup-error") {
      result.get = () => {
        throw new Error("header lookup failed");
      };
    }
    return result;
  };
  const slot = "alibi.compat.framework-loader-check";
  const moduleSource = `export const headers = () => globalThis[Symbol.for(${JSON.stringify(slot)})]();`;
  const moduleURL = `data:text/javascript,${encodeURIComponent(moduleSource)}`;
  host[Symbol.for(slot)] = headers;
  const hook = registerHooks({
    resolve(specifier, context, next) {
      const fromAlibi = context.parentURL?.startsWith(frameworkPackage.href);
      if (specifier === "next/headers.js") {
        const loads = fromAlibi ? ++alibiLoads : ++pinnedLoads;
        if (loads === 1) throw new Error("temporary module resolution failure");
        return { url: moduleURL, shortCircuit: true };
      }
      if (specifier === "better-auth/cookies" && fromAlibi) {
        return { url: resolveFrameworkCookies(), shortCircuit: true };
      }
      return next(specifier, context);
    },
  });
  try {
    const pinned = await import("better-auth/next-js");
    const auth = betterAuth({
      baseURL: "http://localhost:3000",
      secret: "framework-loader-fixture-secret-with-32-characters",
      logger: { disabled: true },
      plugins: [pinned.nextCookies()],
    });
    const next = frameworkRequire("@alibi-auth/frameworks/next-js") as typeof AlibiNext;
    const dispatch = withFrameworkCookies(() => Response.json(null), [next.nextCookies()]);
    for (const invoke of [
      () => auth.api.getSession({ headers: new Headers() }),
      async () => (await dispatch({ path: "/get-session" })).json(),
    ]) {
      reads = 0;
      mode = "ordinary";
      expect(await invoke()).toBeNull();
      expect(reads).toBe(0);
      expect(await invoke()).toBeNull();
      mode = "unavailable";
      expect(await invoke()).toBeNull();
      mode = "lookup-error";
      await expect(invoke()).rejects.toThrow("header lookup failed");
      mode = "ordinary";
      expect(await invoke()).toBeNull();
      expect(reads).toBe(4);
    }
    expect([pinnedLoads, alibiLoads]).toEqual([2, 2]);
  } finally {
    hook.deregister();
    delete host[Symbol.for(slot)];
  }
});
