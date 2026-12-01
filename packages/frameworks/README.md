# Alibi framework adapters

Mount an Alibi auth server behind a JavaScript framework and keep using the Better Auth client. The package exports route handlers for Node, Next.js, SolidStart, and SvelteKit, and cookie hooks for Next.js, SvelteKit, and TanStack Start for React and Solid.

## Public auth routes

Mount Alibi and the framework handler at the same path. Configure Alibi with the browser-facing origin so OAuth callbacks, redirect destinations, and cookies use that origin.

```ts
// Next.js app/api/auth/[...all]/route.ts
import { createAlibiHandler } from "@alibi-auth/frameworks";
import { toNextJsHandler } from "@alibi-auth/frameworks/next-js";

const handleAuth = createAlibiHandler(process.env.ALIBI_ORIGIN!);
export const { GET, POST, PATCH, PUT, DELETE } = toNextJsHandler(handleAuth);
```

`ALIBI_ORIGIN` is the HTTP origin of the Rust server, for example `http://alibi.internal:3200`. Use the host runtime's trusted peer or proxy metadata in the optional `getClientIP` callback when Alibi should rate-limit by the original client address. The handler forwards request bodies, redirects, and separate `Set-Cookie` headers.

| Runtime    | Package subpath | Adapter                                                                                              |
| ---------- | --------------- | ---------------------------------------------------------------------------------------------------- |
| Node       | `/node`         | `toNodeHandler(auth)`                                                                                |
| Next.js    | `/next-js`      | `toNextJsHandler(auth)`                                                                              |
| SolidStart | `/solid-start`  | `toSolidStartHandler(auth)`                                                                          |
| SvelteKit  | `/svelte-kit`   | `toSvelteKitHandler({ handler, options })` or `svelteKitHandler({ auth, event, resolve, building })` |

For the SvelteKit hook, supply the public origin and the auth mount path in `auth.options`. Requests outside the auth path and requests during a build go to `resolve`.

## Logical calls and framework cookie stores

Use `withFrameworkCookies` with an application-owned dispatcher that already has trusted access to the Rust server API. Supply the logical endpoint path and the session cookie or headers as required by that dispatcher. Apply the `suppressSessionRefresh` option through Rust's `ServerEndpoint::without_session_refresh()` when the framework selects a read-only Next.js Server Component context.

```ts
import { withFrameworkCookies } from "@alibi-auth/frameworks";
import { nextCookies } from "@alibi-auth/frameworks/next-js";
import { dispatchAlibi } from "./private-auth-dispatch.js";

export const callAuth = withFrameworkCookies(dispatchAlibi, [nextCookies()]);
```

The trusted dispatcher returns a Web `Response` with the original status, body, and individual `Set-Cookie` headers. The framework hook publishes those cookies in the current request context. Register cookie hooks after any hooks that add cookies, and obtain session refresh decisions from the framework request context.

SvelteKit supplies its request event through `sveltekitCookies(getRequestEvent)`. Import `tanstackStartCookies()` from `@alibi-auth/frameworks/tanstack-start` for React or `@alibi-auth/frameworks/tanstack-start/solid` for Solid.
