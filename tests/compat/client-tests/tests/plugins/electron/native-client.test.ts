import { AsyncLocalStorage } from "node:async_hooks";
import { createRequire, registerHooks } from "node:module";
import { pathToFileURL } from "node:url";

import type { BetterAuthClientPlugin } from "@better-auth/core";
import { createAuthClient } from "better-auth/client";
import { expect } from "vitest";

import { authProfilePath } from "../../../support/profiles";
import { compatScenario } from "../../../support/scenario";

const runtime = Symbol.for("alibi.compat.electron.runtime");
const stub = `
const fixture = () => globalThis[Symbol.for("alibi.compat.electron.runtime")];
export const shell = { openExternal: async (url, options) => fixture().openExternal(url, options) };
export const contextBridge = { exposeInMainWorld: (key, action) => fixture().expose(key, action) };
export default {
  app: { userAgentFallback: "alibi-desktop-fixture", whenReady: async () => {} },
  protocol: {
    registerSchemesAsPrivileged: (schemes) => fixture().registerSchemes(schemes),
    handle: (scheme, action) => fixture().handleScheme(scheme, action),
  },
  shell, contextBridge,
  ipcMain: { handle: (channel, action) => fixture().handle(channel, action) },
  ipcRenderer: {
    invoke: (channel, argument) => fixture().invoke(channel, argument),
    on: (channel, listener) => fixture().listen(channel, listener),
    off: (channel, listener) => fixture().unlisten(channel, listener),
  },
  webContents: { getFocusedWebContents: () => fixture().window.webContents },
  safeStorage: {
    isEncryptionAvailable: () => true,
    encryptString: (text) => Buffer.from(text).reverse(),
    decryptString: (bytes) => Buffer.from(bytes).reverse().toString(),
  },
};
`;

type User = { id: string; email: string; name: string; image: string | null };
type Bridges = {
  getUser(): Promise<User | null>;
  requestAuth(options?: { provider: string }): Promise<void>;
  authenticate(options: { token: string }): Promise<void>;
  onAuthenticated(callback: (user: User) => void): () => void;
  signOut(): Promise<void>;
};

type Listener = (event: unknown, value: unknown) => unknown;
type ElectronModule = {
  electronClient(options: {
    protocol: string;
    signInURL: string;
    storage: { getItem(key: string): string | null; setItem(key: string, value: string): void };
    userImageProxy: { enabled: boolean };
  }): BetterAuthClientPlugin & {
    getActions: NonNullable<BetterAuthClientPlugin["getActions"]>;
  };
};

const requireReference = createRequire(
  new URL("../../../../reference-server/package.json", import.meta.url),
);

compatScenario(
  "the published Electron desktop client exchanges a browser grant over its renderer bridge",
  async (ctx) => {
    const loader = registerHooks({
      resolve(specifier, context, next) {
        return specifier === "electron"
          ? { url: `data:text/javascript,${encodeURIComponent(stub)}`, shortCircuit: true }
          : next(specifier, context);
      },
    });
    const processMode = new AsyncLocalStorage<"browser" | "renderer">();
    const processType = Object.getOwnPropertyDescriptor(process, "type");
    const contextIsolation = Object.getOwnPropertyDescriptor(process, "contextIsolated");
    Object.defineProperty(process, "type", {
      configurable: true,
      get: () => processMode.getStore() ?? "browser",
    });
    Object.defineProperty(process, "contextIsolated", { configurable: true, value: true });

    const handlers = new Map<string, Listener>();
    const listeners = new Map<string, Set<Listener>>();
    const bridges: Record<string, unknown> = {};
    const storage = new Map<string, string>();
    const schemes = new Map<string, (request: Request) => Promise<Response>>();
    let opened: URL | undefined;
    const environment = {
      registerSchemes(value: unknown) {
        expect(value).toEqual([
          {
            scheme: "user-image",
            privileges: { standard: false, secure: true, bypassCSP: true, stream: true },
          },
        ]);
      },
      handleScheme(scheme: string, action: (request: Request) => Promise<Response>) {
        schemes.set(scheme, action);
      },
      async openExternal(url: string, options: { activate: boolean }) {
        expect(options.activate).toBe(true);
        opened = new URL(url);
      },
      expose(key: string, action: unknown) {
        bridges[key] = action;
      },
      handle(channel: string, action: Listener) {
        handlers.set(channel, action);
      },
      invoke(channel: string, argument: unknown) {
        return processMode.run("browser", () => handlers.get(channel)!(null, argument));
      },
      listen(channel: string, listener: Listener) {
        if (!listeners.has(channel)) listeners.set(channel, new Set());
        listeners.get(channel)!.add(listener);
      },
      unlisten(channel: string, listener: Listener) {
        listeners.get(channel)?.delete(listener);
      },
      window: {
        webContents: {
          send(channel: string, value: unknown) {
            processMode.run("renderer", () => {
              for (const listener of listeners.get(channel) ?? []) void listener(null, value);
            });
          },
        },
      },
    };
    Object.defineProperty(globalThis, runtime, { configurable: true, value: environment });

    try {
      const clientModuleURL = pathToFileURL(
        requireReference.resolve("@better-auth/electron/client"),
      ).href;
      const preloadURL = pathToFileURL(
        requireReference.resolve("@better-auth/electron/preload"),
      ).href;
      const { electronClient } = (await import(
        /* @vite-ignore */ clientModuleURL
      )) as ElectronModule;
      const { setupRenderer } = (await import(/* @vite-ignore */ preloadURL)) as {
        setupRenderer(): void;
      };
      const profile = authProfilePath("electron");
      const baseURL = ctx.baseURL + profile;
      const ready = await ctx.actor("electron-sdk-control", "electron").fetch(`${baseURL}/ok`);
      expect(ready.status).toBe(200);
      const electron = createAuthClient({
        baseURL,
        plugins: [
          electronClient({
            protocol: "com.fixture.desktop",
            signInURL: `${ctx.baseURL}/desktop-sign-in`,
            userImageProxy: { enabled: true },
            storage: {
              getItem: (key) => storage.get(key) ?? null,
              setItem: (key, value) => {
                storage.set(key, value);
              },
            },
          }),
        ],
        fetchOptions: {
          customFetchImpl: async (input, init) => {
            const request = new Request(input, init);
            expect(request.headers.get("origin")).toBe("com.fixture.desktop:/");
            expect(request.headers.get("user-agent")).toBe("alibi-desktop-fixture");
            expect(request.headers.get("x-skip-oauth-proxy")).toBe("true");
            request.headers.set("origin", ctx.baseURL);
            return fetch(request);
          },
        },
      }) as unknown as {
        setupMain(config: { bridges: boolean; getWindow(): typeof environment.window }): void;
      };

      electron.setupMain({ bridges: true, getWindow: () => environment.window });
      processMode.run("renderer", () => setupRenderer());
      const renderer = bridges as Bridges;
      const runRenderer = <T>(action: () => T) => processMode.run("renderer", action);
      expect(await runRenderer(() => renderer.getUser())).toBeNull();

      await runRenderer(() => renderer.requestAuth({ provider: "github" }));
      expect(opened?.pathname).toBe(`${profile}/electron/init-oauth-proxy`);
      const browser = await fetch(opened!, { redirect: "manual" });
      expect(browser.status).toBe(302);
      expect(new URL(browser.headers.get("location")!).hostname).toBe("github.com");
      const email = ctx.uniqueEmail("electron-native");
      const png =
        "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+X3foAAAAASUVORK5CYII=";
      const signup = await fetch(`${baseURL}/sign-up/email?${opened!.searchParams}`, {
        method: "POST",
        headers: { "content-type": "application/json", origin: ctx.baseURL },
        body: JSON.stringify({
          email,
          password: "password123",
          name: "Desktop User",
          image: `data:image/png;base64,${png}`,
        }),
      });
      expect(signup.status).toBe(200);
      const token = signup.headers
        .getSetCookie()
        .find((cookie) => cookie.startsWith("better-auth.electron="))
        ?.split(";", 1)[0]
        ?.slice("better-auth.electron=".length);
      expect(token).toBeTruthy();

      const received: User[] = [];
      const unsubscribe = runRenderer(() =>
        renderer.onAuthenticated((user) => {
          received.push(user);
        }),
      );
      await runRenderer(() => renderer.authenticate({ token: token! }));
      unsubscribe();
      expect(received).toMatchObject([{ email, name: "Desktop User" }]);
      const storedCookie = storage.get("better-auth.cookie")!;
      expect(storedCookie).toBeTruthy();
      expect(storedCookie).not.toContain("better-auth.session_token");
      expect(JSON.parse(Buffer.from(storedCookie, "base64").reverse().toString())).toHaveProperty([
        "better-auth.session_token",
        "value",
      ]);
      const signedIn = await runRenderer(() => renderer.getUser());
      expect(signedIn?.email).toBe(email);
      expect(signedIn?.image).toBe(`user-image://${signedIn?.id}`);
      const loadImage = schemes.get("user-image")!;
      expect(loadImage).toBeTypeOf("function");
      const image = await loadImage(new Request(signedIn!.image!));
      expect(image.status).toBe(200);
      expect(image.headers.get("content-type")).toBe("image/png");
      expect(image.headers.get("cache-control")).toBe("private, max-age=3600");
      expect(Buffer.from(await image.arrayBuffer())).toEqual(Buffer.from(png, "base64"));
      await expect(runRenderer(() => renderer.authenticate({ token: token! }))).rejects.toThrow(
        "Code verifier not found.",
      );
      await runRenderer(() => renderer.signOut());
      expect(await runRenderer(() => renderer.getUser())).toBeNull();
      expect((await loadImage(new Request(signedIn!.image!))).status).toBe(404);
      return {
        name: signedIn?.name,
        deliveredToRenderer: received.length,
        imageContentType: image.headers.get("content-type"),
        signedOut: true,
      };
    } finally {
      loader.deregister();
      Reflect.deleteProperty(globalThis, runtime);
      if (processType) Object.defineProperty(process, "type", processType);
      else Reflect.deleteProperty(process, "type");
      if (contextIsolation) Object.defineProperty(process, "contextIsolated", contextIsolation);
      else Reflect.deleteProperty(process, "contextIsolated");
    }
  },
);
