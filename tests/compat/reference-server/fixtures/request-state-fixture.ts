import {
  defineRequestState,
  getCurrentRequestState,
  hasRequestState,
  runWithRequestState,
} from "@better-auth/core/context";
import { memoryAdapter } from "@better-auth/memory-adapter";
import { type BetterAuthOptions, betterAuth } from "better-auth";
import { createAuthEndpoint, createAuthMiddleware } from "better-auth/api";

const path = "/request-state-sample";
const header = "x-request-state-counter";

export async function requestStateFixture(options: BetterAuthOptions, origin: string) {
  let initializations = 0;
  const counter = defineRequestState(() => {
    initializations++;
    return 0;
  });
  const independent = defineRequestState(() => 70);
  const auth = betterAuth({
    ...options,
    baseURL: origin,
    basePath: "/api/auth",
    database: memoryAdapter({ user: [], session: [], account: [], verification: [] }),
    rateLimit: { enabled: false },
    plugins: [
      {
        id: "request-state-sample",
        hooks: {
          before: [
            {
              matcher: (ctx) => ctx.path === path,
              handler: createAuthMiddleware(async () => {
                await counter.set((await counter.get()) + 1);
              }),
            },
          ],
          after: [
            {
              matcher: (ctx) => ctx.path === path,
              handler: createAuthMiddleware(async (ctx) => {
                const count = await counter.get();
                await counter.set(count + 100);
                ctx.setHeader(header, String(count));
              }),
            },
          ],
        },
        endpoints: {
          stateSample: createAuthEndpoint(path, { method: "GET" }, async (ctx) => {
            const count = await counter.get();
            await new Promise<void>((complete) => setImmediate(complete));
            const afterYield = await counter.get();
            await counter.set(count + 10);
            return ctx.json({ count, afterYield, independent: await independent.get() });
          }),
        },
      },
    ],
  });
  const callDirect = async () => {
    const output = await auth.api.stateSample({ returnHeaders: true });
    return { body: output.response, counter: output.headers.get(header) };
  };
  const callHttp = async () => {
    const response = await auth.handler(new Request(new URL(`/api/auth${path}`, origin)));
    if (!response.ok) throw new Error(`Request state sample returned ${response.status}`);
    return { body: await response.json(), counter: response.headers.get(header) };
  };
  const outside = await hasRequestState();
  const missing = await getCurrentRequestState().then(
    () => false,
    (error) => error instanceof Error && error.message.includes("No request state found"),
  );
  const scope = new WeakMap<object, unknown>();
  const reused = await runWithRequestState(scope, async () => {
    await counter.set(5);
    const first = await callDirect();
    const nested = await runWithRequestState(new WeakMap(), callDirect);
    const second = await callDirect();
    await new Promise<void>((complete, fail) => {
      setImmediate(() => {
        void counter
          .get()
          .then((value) => counter.set(value + 1))
          .then(complete, fail);
      });
    });
    const detached = await counter.get();
    const restored = (await getCurrentRequestState()) === scope;
    return { first, nested, second, restored, detached };
  });
  const [direct, firstHttp, secondHttp] = await Promise.all([callDirect(), callHttp(), callHttp()]);
  return Response.json({
    outside,
    missing,
    reused,
    direct,
    http: [firstHttp, secondHttp],
    after: await hasRequestState(),
    initializations,
  });
}
