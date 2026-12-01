import { createRequire, registerHooks } from "node:module";
import { setImmediate, setTimeout } from "node:timers/promises";
import { pathToFileURL } from "node:url";

import type { BetterAuthClientPlugin } from "@better-auth/core";
import { createAuthClient } from "better-auth/client";
import { expect } from "vitest";

import { authProfilePath } from "../../../support/profiles";
import { compatScenario } from "../../../support/scenario";

const nativeBrowser = "alibi.compat.expo.browser";
const nativeEventsKey = "alibi.compat.expo.events";
const nativeEvents = Symbol.for(nativeEventsKey);
const modules = new Map([
  [
    "react-native",
    `export const Platform = { OS: "ios" };
     export const AppState = { addEventListener: (...args) => globalThis[Symbol.for(${JSON.stringify(nativeEventsKey)})].addAppStateListener(...args) };`,
  ],
  ["expo-constants", 'export default { expoConfig: { scheme: "nativeapp" } };'],
  ["expo-linking", 'export const createURL = (path) => "nativeapp://" + path.replace(/^\\//, "");'],
  [
    "expo-network",
    `export const addNetworkStateListener = (...args) => globalThis[Symbol.for(${JSON.stringify(nativeEventsKey)})].addNetworkListener(...args);`,
  ],
  [
    "expo-web-browser",
    `export const openAuthSessionAsync = (...arguments_) => globalThis[Symbol.for(${JSON.stringify(nativeBrowser)})](...arguments_);`,
  ],
]);
const requireReference = createRequire(
  new URL("../../../../reference-server/package.json", import.meta.url),
);

function registerNativeModules() {
  return registerHooks({
    resolve(specifier, context, next) {
      const stub = modules.get(specifier);
      return stub === undefined
        ? next(specifier, context)
        : { url: `data:text/javascript,${encodeURIComponent(stub)}`, shortCircuit: true };
    },
  });
}

function nativeStorage() {
  const entries = new Map<string, string>();
  const write = (key: string, value: string) => {
    expect(Buffer.byteLength(value)).toBeLessThanOrEqual(1800);
    entries.set(key, value);
  };
  return {
    entries,
    getItem: (key: string) => entries.get(key) ?? null,
    getItemAsync: async (key: string) => entries.get(key) ?? null,
    setItem: write,
    setItemAsync: async (key: string, value: string) => write(key, value),
    deleteItemAsync: async (key: string) => {
      entries.delete(key);
    },
  };
}

type ExpoClientModule = {
  setupExpoFocusManager(): { subscribe(listener: (state: boolean) => void): () => void };
  setupExpoOnlineManager(): { subscribe(listener: (state: boolean) => void): () => void };
  expoClient(options: {
    storage: ReturnType<typeof nativeStorage>;
    webBrowserOptions: { preferEphemeralSession: boolean };
  }): BetterAuthClientPlugin;
};

type ExpoPluginsModule = {
  lastLoginMethodClient(options: {
    storage: ReturnType<typeof nativeStorage>;
  }): BetterAuthClientPlugin & {
    getActions(): {
      getLastUsedLoginMethod(): string | null;
      isLastUsedLoginMethod(method: string): boolean;
      clearLastUsedLoginMethod(): Promise<void>;
    };
  };
};

compatScenario(
  "the published Expo native client uses Alibi's session and OAuth proxy wire contracts",
  async (ctx) => {
    const loader = registerNativeModules();
    try {
      const moduleURL = pathToFileURL(requireReference.resolve("@better-auth/expo/client")).href;
      const { expoClient } = (await import(/* @vite-ignore */ moduleURL)) as ExpoClientModule;
      const pluginsURL = pathToFileURL(requireReference.resolve("@better-auth/expo/plugins")).href;
      const { lastLoginMethodClient } = (await import(
        /* @vite-ignore */ pluginsURL
      )) as ExpoPluginsModule;
      const profile = "expo";
      const baseURL = `${ctx.baseURL}${authProfilePath(profile)}`;
      const instrumented = ctx.actor("expo-native", profile).fetch;
      const storage = nativeStorage();
      const preferEphemeralSession = true;
      let browserOpened = false;
      Object.defineProperty(globalThis, Symbol.for(nativeBrowser), {
        configurable: true,
        value: async (proxyURL: string, callbackURL: string, options: unknown) => {
          expect(new URL(proxyURL).pathname).toBe(
            `${authProfilePath(profile)}/expo-authorization-proxy`,
          );
          expect(callbackURL).toBe("nativeapp://signed-in");
          expect(options).toEqual({ preferEphemeralSession });
          const browser = await instrumented(proxyURL, { redirect: "manual", credentials: "omit" });
          expect(browser.status).toBe(302);
          const location = new URL(browser.headers.get("location")!);
          expect(location.origin + location.pathname).toBe(
            "https://github.com/login/oauth/authorize",
          );
          expect(location.searchParams.get("client_id")).toBe("expo-client");
          const callback = await instrumented(
            `${baseURL}/callback-expo-fixture?target=${encodeURIComponent(callbackURL)}`,
            { redirect: "manual", credentials: "omit" },
          );
          expect(callback.status).toBe(302);
          browserOpened = true;
          return { type: "success", url: callback.headers.get("location") };
        },
      });

      const newClient = () =>
        createAuthClient({
          baseURL,
          plugins: [
            expoClient({ storage, webBrowserOptions: { preferEphemeralSession } }),
            lastLoginMethodClient({ storage }),
          ],
          fetchOptions: { customFetchImpl: instrumented },
        });
      const client = newClient();
      expect(client.getLastUsedLoginMethod()).toBeNull();
      const social = await client.signIn.social({ provider: "github", callbackURL: "/signed-in" });
      expect(social.error).toBeNull();
      expect(browserOpened).toBe(true);
      const browserCookies = JSON.parse(storage.getItem("better-auth_cookie") ?? "{}");
      expect(browserCookies["fixture-session"].value).toBe("cookie-value");

      const email = ctx.uniqueEmail("expo-native");
      const name = "élève".repeat(480);
      const signedUp = await client.signUp.email({ email, name, password: "password123" });
      expect(signedUp.error).toBeNull();
      expect(client.isLastUsedLoginMethod("email")).toBe(true);
      const cached = await client.getSession();
      expect(cached.data?.user.email).toBe(email);
      expect(cached.data?.user.name).toBe(name);
      const chunked = storage.getItem("better-auth_session_data")?.startsWith("\u0001ba-chunks:");
      expect(chunked).toBe(true);
      const restoredClient = newClient();
      const lastLoginMethod = restoredClient.getLastUsedLoginMethod();
      expect(lastLoginMethod).toBe("email");
      const restored = await restoredClient.getSession();
      expect(restored.data).toEqual(cached.data);
      expect((await client.$fetch("/sign-out", { method: "POST", body: {} })).error).toBeNull();
      expect(storage.getItem("better-auth_cookie")).toBe("{}");
      expect(storage.getItem("better-auth_session_data")).toBe("{}");
      expect((await restoredClient.getSession()).data).toBeNull();
      expect(restoredClient.getLastUsedLoginMethod()).toBe("email");
      await restoredClient.clearLastUsedLoginMethod();
      expect(newClient().getLastUsedLoginMethod()).toBeNull();
      return { browserOpened, chunked, stableSession: Boolean(restored.data), lastLoginMethod };
    } finally {
      Reflect.deleteProperty(globalThis, Symbol.for(nativeBrowser));
      loader.deregister();
    }
  },
);

compatScenario("Expo reloads its mounted session on foreground and reconnect", async (ctx) => {
  const loader = registerNativeModules();
  const windowDescriptor = Object.getOwnPropertyDescriptor(globalThis, "window");
  let appStateListener: ((state: string) => void) | undefined;
  let networkListener: ((state: { isInternetReachable: boolean }) => void) | undefined;
  Object.defineProperty(globalThis, nativeEvents, {
    configurable: true,
    value: {
      addAppStateListener(event: string, listener: NonNullable<typeof appStateListener>) {
        expect(event).toBe("change");
        appStateListener = listener;
        return {
          remove: () => {
            appStateListener = undefined;
          },
        };
      },
      addNetworkListener(listener: NonNullable<typeof networkListener>) {
        networkListener = listener;
        return {
          remove: () => {
            networkListener = undefined;
          },
        };
      },
    },
  });
  let unsubscribe: (() => void) | undefined;
  let stopFocus: (() => void) | undefined;
  let stopOnline: (() => void) | undefined;
  try {
    const moduleURL = pathToFileURL(requireReference.resolve("@better-auth/expo/client")).href;
    const { expoClient, setupExpoFocusManager, setupExpoOnlineManager } = (await import(
      /* @vite-ignore */ moduleURL
    )) as ExpoClientModule;
    const baseURL = `${ctx.baseURL}${authProfilePath("expo")}`;
    const actor = ctx.actor("expo-events", "expo");
    const storage = nativeStorage();
    let sessionReads = 0;
    const createClient = () =>
      createAuthClient({
        baseURL,
        plugins: [expoClient({ storage, webBrowserOptions: { preferEphemeralSession: true } })],
        fetchOptions: {
          customFetchImpl: (input, init) => {
            const url = new URL(input instanceof Request ? input.url : input);
            if (url.pathname === `${authProfilePath("expo")}/get-session`) sessionReads += 1;
            return actor.fetch(input, init);
          },
        },
      });
    const email = ctx.uniqueEmail("expo-events");
    const signup = await createClient().signUp.email({
      email,
      name: "Expo Events",
      password: "password123",
    });
    expect(signup.error).toBeNull();

    Object.defineProperty(globalThis, "window", { configurable: true, value: new EventTarget() });
    const client = createClient();
    unsubscribe = client.useSession.subscribe(() => {});
    const session = () => client.useSession.get().data;
    await expect.poll(session).toMatchObject({ user: { email } });
    await expect.poll(() => networkListener).toBeTypeOf("function");
    expect(appStateListener).toBeTypeOf("function");
    const initialReads = sessionReads;

    const focusEvents: boolean[] = [];
    const onlineEvents: boolean[] = [];
    stopFocus = setupExpoFocusManager().subscribe((state) => focusEvents.push(state));
    stopOnline = setupExpoOnlineManager().subscribe((state) => onlineEvents.push(state));
    const network = (isInternetReachable: boolean) => networkListener!({ isInternetReachable });
    const appState = (state: string) => appStateListener!(state);
    network(false);
    network(false);
    appState("background");
    appState("background");
    appState("active");
    appState("active");
    expect(onlineEvents).toEqual([false]);
    expect(focusEvents).toEqual([false, true]);
    await setImmediate();
    expect(sessionReads).toBe(initialReads);

    network(true);
    network(true);
    expect(onlineEvents).toEqual([false, true]);
    await expect.poll(() => sessionReads).toBe(initialReads + 1);
    await expect.poll(() => client.useSession.get().isRefetching).toBe(false);
    expect(session()).toMatchObject({ user: { email } });
    appState("background");
    // The pinned client rate-limits native focus and connectivity reads together.
    await setTimeout(5_000);
    appState("active");
    await expect.poll(() => sessionReads).toBe(initialReads + 2);
    await expect.poll(() => client.useSession.get().isRefetching).toBe(false);
    expect(session()).toMatchObject({ user: { email } });
    return { reconnectReads: 1, foregroundReads: 1 };
  } finally {
    try {
      stopFocus?.();
      stopOnline?.();
      unsubscribe?.();
      await expect
        .poll(() => [appStateListener, networkListener], { timeout: 3_000 })
        .toEqual([undefined, undefined]);
    } finally {
      if (windowDescriptor) Object.defineProperty(globalThis, "window", windowDescriptor);
      else Reflect.deleteProperty(globalThis, "window");
      Reflect.deleteProperty(globalThis, nativeEvents);
      loader.deregister();
    }
  }
});
