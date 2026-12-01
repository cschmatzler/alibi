import { AsyncLocalStorage } from "node:async_hooks";

import { createAuthClient } from "better-auth/client";
import { parseSetCookieHeader, setCookieToHeader } from "better-auth/cookies";

import type { ScenarioContext } from "../scenario";

const defaultUser = { email: "test@test.com", password: "test123456", name: "test user" };

type TestUser = typeof defaultUser & { image?: string };

function sessionSetter(headers: Headers) {
  return ({ response }: { response: Response }) => {
    const raw = response.headers.get("set-cookie");
    if (raw) {
      const signed = parseSetCookieHeader(raw).get("better-auth.session_token")?.value;
      headers.set("cookie", `better-auth.session_token=${signed}`);
    }
  };
}

/** Reproduce the upstream helper's seed and request-scoped client cookie for one fixture. */
export function pinnedTestInstance(ctx: ScenarioContext) {
  let created = false;
  return async (options?: unknown, config?: { testUser?: Partial<TestUser> }) => {
    if (
      created ||
      options !== undefined ||
      Object.keys(config ?? {}).some((key) => key !== "testUser")
    ) {
      throw new Error("The paired default fixture can host one upstream test instance");
    }
    created = true;
    const testUser: TestUser = { ...defaultUser, ...config?.testUser };
    const actor = ctx.actor("upstream");
    const scopedHeaders = new AsyncLocalStorage<Headers>();
    const client = createAuthClient({
      baseURL: ctx.baseURL,
      fetchOptions: {
        customFetchImpl(input, init) {
          const headers = new Headers(scopedHeaders.getStore());
          for (const [name, value] of new Headers(init?.headers)) headers.set(name, value);
          return actor.fetch(input, { ...init, headers, credentials: "omit" });
        },
      },
    });
    const seed = await client.signUp.email(testUser);
    if (seed.error || seed.data?.user.email !== testUser.email) {
      throw new Error("The default upstream fixture did not create its test user");
    }
    const signInWithTestUser = async () => {
      const headers = new Headers();
      const result = await client.signIn.email({
        email: testUser.email,
        password: testUser.password,
        fetchOptions: { onSuccess: sessionSetter(headers) },
      });
      if (result.error || !headers.has("cookie")) {
        throw new Error("The default upstream fixture did not issue a test session");
      }
      return {
        user: result.data?.user,
        headers,
        async runWithUser(fn: (headers: Headers) => Promise<void>) {
          await scopedHeaders.run(headers, () => fn(headers));
        },
      };
    };
    const auth = {
      async handler(request: Request) {
        const { pathname, search } = new URL(request.url);
        const target = new URL(ctx.baseURL);
        target.pathname = pathname;
        target.search = search;
        return actor.fetch(target, {
          method: request.method,
          headers: request.headers,
          body: request.body ? await request.arrayBuffer() : undefined,
          credentials: "omit",
          redirect: "manual",
        });
      },
    };
    return {
      auth,
      client,
      testUser,
      signInWithTestUser,
      sessionSetter,
      cookieSetter: setCookieToHeader,
    };
  };
}
