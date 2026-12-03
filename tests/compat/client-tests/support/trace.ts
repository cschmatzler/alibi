import { createHash } from "node:crypto";

import { Cookie, CookieJar } from "tough-cookie";

import { rememberTracedTransport } from "./assurance/exact-transport";
import { mutateTransport, type WireRequestTarget } from "./assurance/wire";
import { exactHttpFetch } from "./exact-http";
import { jsonShape } from "./normalize";
import { oauthProtocolQuotaSeconds } from "./oauth-protocol-quota";
import { requestWindow, type RequestWindow } from "./trace-window";
export { requestWindow, type RequestWindow } from "./trace-window";

/** Retain application headers and cookies, not HTTP-engine framing or clocks. */
export function applicationHeaders(headers: Headers): Record<string, string> {
  return Object.fromEntries(
    [...headers].filter(
      ([name]) =>
        ![
          "date",
          "server",
          "connection",
          "keep-alive",
          "content-length",
          "transfer-encoding",
        ].includes(name),
    ),
  );
}

/** Complete response observations, kept in memory; reports contain paths rather than secrets. */
export type TraceEntry = {
  [requestWindow]?: RequestWindow;
  actor: string;
  method: string;
  path: string;
  requestBodyShape: unknown;
  responseStatus: number;
  responseHeaders: Record<string, string>;
  responseCookies: Record<string, unknown>;
  responseBodyShape: unknown;
  /** Complete auth and observed application creation responses; other controls retain shapes. */
  responseBody?: unknown;
  /** Complete rejection payload, compared by value: error wire text carries no runtime entropy. */
  responseErrorBody?: unknown;
};

function bodyShape(text: string) {
  if (!text) {
    return null;
  }
  try {
    return jsonShape(JSON.parse(text));
  } catch {
    return "string";
  }
}

/** Every 4xx/5xx body is compared literally through the identity bijection, not as a shape. */
function errorBody(status: number, text: string): unknown {
  if (status < 400) {
    return undefined;
  }
  if (!text) {
    return null;
  }
  try {
    return JSON.parse(text);
  } catch {
    return text;
  }
}

function responseCookies(response: Response) {
  const result: Record<string, unknown> = {};
  for (const raw of response.headers.getSetCookie()) {
    const cookie = Cookie.parse(raw);
    if (!cookie) {
      throw new Error("Unparseable Set-Cookie header");
    }
    // Last Set-Cookie for an identical scope wins, just as it does in the jar.
    result[`${cookie.key};${cookie.domain ?? ""};${cookie.path ?? "/"}`] = {
      path: cookie.path ?? null,
      domain: cookie.domain ?? null,
      httpOnly: cookie.httpOnly,
      secure: cookie.secure,
      sameSite: cookie.sameSite ?? null,
      maxAge: cookie.maxAge ?? null,
      // RFC 6265: Max-Age takes precedence over Expires.
      expiresAt:
        cookie.maxAge === undefined && cookie.expires instanceof Date
          ? cookie.expires.toISOString()
          : null,
    };
  }
  return result;
}

function sessionReceipt(request: Headers, response: Headers) {
  const select = (values: string[]) => {
    const cookies = values
      .map((value) => Cookie.parse(value))
      .filter(
        (cookie) =>
          cookie &&
          /^(?:__Secure-)?(?:better-auth\.session_token|device-proof\.session_token|configured-device-token)$/.test(
            cookie.key,
          ) &&
          cookie.value &&
          cookie.maxAge !== 0,
      );
    return cookies.length === 1 ? `${cookies[0]!.key}=${cookies[0]!.value}` : undefined;
  };
  const sessionCookie = select((request.get("cookie") ?? "").split(";"));
  const issuedSessionCookie = select(response.getSetCookie());
  const account = response
    .getSetCookie()
    .map((raw) => Cookie.parse(raw))
    .filter(
      (cookie) =>
        cookie &&
        /^(?:__Secure-)?better-auth\.account_data$/.test(cookie.key) &&
        cookie.value &&
        cookie.maxAge !== 0,
    );
  const trust = response
    .getSetCookie()
    .map((raw) => Cookie.parse(raw))
    .filter(
      (cookie) =>
        cookie && /^(?:__Secure-)?better-auth\.trust_device$/.test(cookie.key) && cookie.value,
    );
  return {
    ...(sessionCookie ? { sessionCookie } : {}),
    ...(issuedSessionCookie ? { issuedSessionCookie } : {}),
    ...(account.length === 1 ? { issuedAccountCookie: account[0]!.value } : {}),
    ...(trust.length === 1 ? { issuedTrustCookie: `${trust[0]!.key}=${trust[0]!.value}` } : {}),
    issuedMultiSessionCookies: response
      .getSetCookie()
      .filter((raw) =>
        /^(?:__Secure-)?(?:better-auth\.session_token|device-proof\.session_token|configured-device-token)_multi-/.test(
          raw,
        ),
      ),
  };
}

// A scenario shares traces across actors. Completion order is a scheduling
// artifact; compare corresponding dispatched requests while retaining every
// response and its original request window.
const nextTraceOrder = new WeakMap<TraceEntry[], number>();
const traceOrder = new WeakMap<TraceEntry, number>();

/** Fetch with an isolated standards-aware cookie jar and complete redirect traces. */
export function createTracingFetch(
  baseURL: string,
  actor: string,
  traces: TraceEntry[],
  authPath = "/api/auth",
) {
  const jar = new CookieJar();
  const origin = new URL(baseURL);
  return async (input: string | URL | Request, init?: RequestInit): Promise<Response> => {
    const target = new URL(input instanceof Request ? input.url : input, baseURL);

    if (
      authPath !== "/api/auth" &&
      target.origin === origin.origin &&
      target.pathname.startsWith("/api/auth/")
    ) {
      target.pathname = `${authPath}${target.pathname.slice("/api/auth".length)}`;
    }

    const requestInit = init?.body instanceof ReadableStream ? { ...init, duplex: "half" } : init;
    const supplied = input instanceof Request ? new Request(input, requestInit) : undefined;
    let request = supplied ? new Request(target, supplied) : new Request(target, requestInit);
    const redirectMode = init?.redirect ?? request.redirect;
    const requestCredentials =
      init?.credentials ??
      (input instanceof Request ? input.credentials : undefined) ??
      "same-origin";

    for (let redirects = 0; redirects <= 10; redirects++) {
      const order = nextTraceOrder.get(traces) ?? 0;
      nextTraceOrder.set(traces, order + 1);
      const url = new URL(request.url);
      const headers = new Headers(request.headers);
      const credentials =
        requestCredentials !== "omit" &&
        (requestCredentials === "include" || url.origin === origin.origin);

      if (credentials && !headers.has("cookie")) {
        const cookies = await jar.getCookieString(url.href, {
          sameSiteContext: url.hostname === origin.hostname ? "strict" : "none",
        });
        if (cookies) {
          headers.set("cookie", cookies);
        }
      }

      if (!headers.has("origin")) {
        headers.set("origin", origin.origin);
      }

      const requestText = await request.clone().text();
      const outbound = new Request(request.clone(), { headers, redirect: "manual" });
      const startedAt = Date.now();
      const transport =
        headers.has("host") || headers.has("sec-fetch-mode") ? exactHttpFetch : fetch;
      const observedResponse = await transport(outbound);
      let statusTarget: WireRequestTarget | undefined;
      const response = await mutateTransport(
        outbound,
        observedResponse,
        url.origin === origin.origin &&
          (process.env.COMPAT_ASSURANCE_EXACT_STATUS === "1" ||
            process.env.COMPAT_ASSURANCE_EXACT_HEADERS === "1")
          ? (target) => {
              statusTarget = target;
            }
          : undefined,
      );

      if (credentials) {
        for (const cookie of response.headers.getSetCookie()) {
          await jar.setCookie(cookie, url.href, { ignoreError: true });
        }
      }

      const selectedHeaders = applicationHeaders(response.headers);
      // Cookies have their own structured observation in a canonical trace.
      delete selectedHeaders["set-cookie"];

      const responseText = await response.clone().text();
      const inputDates: Record<string, string> = {};
      let inputOwner: RequestWindow["inputOwner"];
      let verificationInput: unknown;
      let oauthProtocolQuota: RequestWindow["oauthProtocolQuota"];

      function dates(value: unknown, path = "") {
        if (!value || typeof value !== "object") {
          return;
        }
        for (const [key, child] of Object.entries(value)) {
          if (["metadata", "custom", "additionalFields", "applicationData"].includes(key)) {
            continue;
          }
          const next = `${path}.${key}`;
          if (
            key.endsWith("At") &&
            typeof child === "string" &&
            /^\d{4}-\d\d-\d\dT/.test(child) &&
            Number.isFinite(Date.parse(child))
          ) {
            inputDates[next] = child;
          } else {
            dates(child, next);
          }
        }
      }

      try {
        const input = JSON.parse(requestText);
        verificationInput = input;
        dates(input);

        if (
          url.pathname === "/__test/server-api/oauth-provider-clients" &&
          request.method === "POST" &&
          input?.action === "protocol-http" &&
          typeof input.mode === "string" &&
          typeof input.path === "string" &&
          typeof input.headers?.["x-forwarded-for"] === "string"
        ) {
          const seconds = oauthProtocolQuotaSeconds(input.mode, input.path);
          if (seconds !== undefined) {
            oauthProtocolQuota = {
              key: JSON.stringify([input.mode, input.path, input.headers["x-forwarded-for"]]),
              seconds,
            };
          }
        }

        // Only this fixture operation explicitly supplies a session deadline.
        if (url.pathname === "/__test/expire-session" && typeof input?.token === "string") {
          inputOwner = { field: "token", value: input.token };
        }
      } catch {
        /* A non-JSON body has no declared clock inputs. */
      }

      let verificationObserverDigest: string | undefined;

      if (request.method === "GET" && url.pathname === "/__test/verification-publications") {
        try {
          verificationObserverDigest = createHash("sha256")
            .update(JSON.stringify(JSON.parse(responseText)))
            .digest("hex");
        } catch {
          /* A non-JSON response remains literal and has no publication admission. */
        }
      }

      let controlObservation: RequestWindow["controlObservation"];
      let remoteJwtSigning: RequestWindow["remoteJwtSigning"];
      let remoteJwtObserver: RequestWindow["remoteJwtObserver"];
      if (url.pathname === "/__test/jwt-remote" && response.status === 200) {
        try {
          const body: unknown = JSON.parse(responseText);
          if (request.method === "POST") {
            remoteJwtSigning = {
              input: verificationInput,
              response: body,
              digest: createHash("sha256")
                .update(JSON.stringify([verificationInput, body]))
                .digest("hex"),
            };
          } else if (request.method === "GET") {
            remoteJwtObserver = {
              body,
              digest: createHash("sha256").update(JSON.stringify(body)).digest("hex"),
            };
          }
        } catch {
          /* Invalid JSON cannot establish a signing publication. */
        }
      }

      if (
        (request.method === "POST" && url.pathname === "/__test/jwt-keyring") ||
        (request.method === "GET" &&
          [
            "/__test/organization-member-addition/state",
            "/__test/social-provider/state",
            "/__test/user-validation/state",
            "/__test/managed-secrets/state",
          ].includes(url.pathname))
      ) {
        try {
          const body: unknown = JSON.parse(responseText);
          controlObservation = {
            kind:
              url.pathname === "/__test/jwt-keyring"
                ? "jwt-keyring"
                : url.pathname.includes("organization-member-addition")
                  ? "member-addition"
                  : url.pathname.includes("managed-secrets")
                    ? "managed-secrets"
                    : url.pathname.includes("user-validation")
                      ? "user-validation"
                      : "social-provider",
            body,
            digest: createHash("sha256").update(JSON.stringify(body)).digest("hex"),
          };
        } catch {
          /* Non-JSON control responses cannot authorize dates. */
        }
      }

      let logicalEndpoint: RequestWindow["logicalEndpoint"];
      if (
        request.method === "POST" &&
        /^\/__test\/server-dispatch(?:-cache)?\/call$/.test(url.pathname)
      ) {
        try {
          const response = JSON.parse(responseText);
          logicalEndpoint = {
            input: structuredClone(verificationInput),
            response,
            digest: createHash("sha256").update(JSON.stringify(response)).digest("hex"),
          };
        } catch {
          /* A non-JSON transport failure cannot authorize a logical issuer. */
        }
      }

      const memberInput = verificationInput as
        | { body?: { organizationId?: unknown; userId?: unknown } }
        | undefined;
      const keyringInput = verificationInput as
        | Partial<RequestWindow["jwtKeyringInput"] & { profile: unknown; operation: unknown }>
        | undefined;
      const applicationKey = (verificationInput as { key?: unknown } | undefined)?.key;
      const isApplicationKeyVerification =
        request.method === "POST" && url.pathname === "/__test/api-key-storage/verify";
      const organizationInput = verificationInput as
        | {
            name?: unknown;
            slug?: unknown;
            keepCurrentActiveOrganization?: unknown;
            organizationId?: unknown;
          }
        | undefined;
      let organizationSessionWrite: RequestWindow["organizationSessionWrite"];
      if (actor === "react" && request.method === "POST") {
        if (
          url.pathname === "/api/auth/organization/create" &&
          typeof organizationInput?.name === "string" &&
          typeof organizationInput.slug === "string" &&
          (organizationInput.keepCurrentActiveOrganization === undefined ||
            organizationInput.keepCurrentActiveOrganization === false)
        ) {
          organizationSessionWrite = {
            kind: "create",
            name: organizationInput.name,
            slug: organizationInput.slug,
          };
        } else if (
          url.pathname === "/api/auth/organization/delete" &&
          typeof organizationInput?.organizationId === "string"
        ) {
          organizationSessionWrite = {
            kind: "delete",
            organizationId: organizationInput.organizationId,
          };
        }
      }
      const entry: TraceEntry = {
        [requestWindow]: {
          startedAt,
          finishedAt: Date.now(),
          inputDates,
          ...(oauthProtocolQuota ? { oauthProtocolQuota } : {}),
          ...(remoteJwtSigning ? { remoteJwtSigning } : {}),
          ...(logicalEndpoint ? { logicalEndpoint } : {}),
          ...(remoteJwtObserver ? { remoteJwtObserver } : {}),
          ...(controlObservation ? { controlObservation } : {}),
          ...(organizationSessionWrite ? { organizationSessionWrite } : {}),
          ...(request.method === "POST" &&
          /\/api\/auth\/(?:sign-in\/social|link-social)$/.test(url.pathname) &&
          typeof (verificationInput as { errorCallbackURL?: unknown })?.errorCallbackURL ===
            "string"
            ? {
                oauthErrorCallbackURL: (verificationInput as { errorCallbackURL: string })
                  .errorCallbackURL,
              }
            : {}),
          ...(request.method === "POST" &&
          url.pathname === "/__test/jwt-keyring" &&
          typeof keyringInput?.profile === "string" &&
          typeof keyringInput.operation === "string"
            ? {
                jwtKeyringInput: {
                  profile: keyringInput.profile,
                  operation: keyringInput.operation,
                  absentRequest: keyringInput.absentRequest,
                  payload: keyringInput.payload,
                  overrideOptions: keyringInput.overrideOptions,
                },
              }
            : {}),
          ...(request.method === "POST" &&
          url.pathname === "/__test/organization-member-addition/server" &&
          typeof memberInput?.body?.organizationId === "string" &&
          typeof memberInput.body.userId === "string"
            ? {
                memberAdditionOwner: {
                  organizationId: memberInput.body.organizationId,
                  userId: memberInput.body.userId,
                },
              }
            : {}),
          ...(url.pathname === "/__test/server-api/bearer" ||
          url.pathname === "/__test/verification-state" ||
          url.pathname === "/__test/social-provider/profile" ||
          /\/(?:email-otp\/send-verification-otp|sign-in\/(?:magic-link|social)|one-time-token\/generate)$/.test(
            url.pathname,
          )
            ? { verificationInput: requestText ? verificationInput : null }
            : {}),
          ...(url.pathname.endsWith("/sign-in/social")
            ? (() => {
                const cookies = response.headers
                  .getSetCookie()
                  .map((value) => Cookie.parse(value))
                  .filter(
                    (value) =>
                      value &&
                      /^(?:__Secure-)?better-auth\.state$/.test(value.key) &&
                      value.maxAge === 300,
                  );
                return cookies.length === 1
                  ? { issuedVerificationStateCookie: `${cookies[0]!.key}=${cookies[0]!.value}` }
                  : {};
              })()
            : {}),
          ...(verificationObserverDigest ? { verificationObserverDigest } : {}),
          ...(isApplicationKeyVerification && typeof applicationKey === "string"
            ? {
                applicationApiKeyHash: createHash("sha256")
                  .update(applicationKey)
                  .digest("base64url"),
              }
            : {}),
          ...(inputOwner ? { inputOwner } : {}),
          ...(url.pathname.endsWith("/sign-in/email")
            ? (() => {
                const cookies = response.headers
                  .getSetCookie()
                  .map((value) => Cookie.parse(value))
                  .filter(
                    (cookie) =>
                      cookie && /^(?:__Secure-)?better-auth\.two_factor$/.test(cookie.key),
                  );
                return {
                  ...(typeof (verificationInput as { email?: unknown })?.email === "string"
                    ? { signInEmail: (verificationInput as { email: string }).email }
                    : {}),
                  ...(cookies.length === 1
                    ? { issuedTwoFactorCookie: `${cookies[0]!.key}=${cookies[0]!.value}` }
                    : {}),
                };
              })()
            : {}),
          ...sessionReceipt(headers, response.headers),
        },
        actor,
        method: request.method,
        path: `${url.pathname}${url.search}`,
        requestBodyShape: bodyShape(requestText),
        responseStatus: response.status,
        responseHeaders: selectedHeaders,
        responseCookies: responseCookies(response),
        responseBodyShape: bodyShape(responseText),
        ...(url.pathname === "/__test/server-api/bearer" ||
        isApplicationKeyVerification ||
        url.pathname === "/__test/api-key/create" ||
        (actor === "siwe-server" &&
          [
            "/__test/siwe-state",
            "/__test/server-api/siwe-nonce",
            "/__test/server-api/siwe-verify",
          ].includes(url.pathname)) ||
        (request.method === "GET" && url.pathname === "/__test/verification-publications") ||
        (request.method === "POST" &&
          [
            "/__test/organization-membership-policy/server",
            "/__test/organization-member-addition/server",
          ].includes(url.pathname)) ||
        /^\/(?:__test\/profiles\/[^/]+\/)?api\/auth(?:\/|$)/.test(url.pathname)
          ? {
              responseBody: (() => {
                if (!responseText) {
                  return null;
                }
                try {
                  return JSON.parse(responseText);
                } catch {
                  return responseText;
                }
              })(),
            }
          : {}),
      };
      const rejected = errorBody(response.status, responseText);

      if (rejected !== undefined) {
        entry.responseErrorBody = rejected;
      }

      if (statusTarget && response === observedResponse) {
        rememberTracedTransport(
          entry,
          { ...statusTarget, actor, dispatch: order, redirectHop: redirects },
          response,
          responseText,
        );
      }
      traceOrder.set(entry, order);
      const position = traces.findIndex((previous) => (traceOrder.get(previous) ?? -1) > order);
      traces.splice(position < 0 ? traces.length : position, 0, entry);
      const location = response.headers.get("location");

      if (
        ![301, 302, 303, 307, 308].includes(response.status) ||
        !location ||
        redirectMode === "manual"
      ) {
        return response;
      }

      if (redirectMode === "error") {
        throw new Error("Unexpected redirect");
      }

      const next = new URL(location, url);
      const nextHeaders = new Headers(request.headers);
      nextHeaders.delete("cookie");

      if (next.origin !== url.origin) {
        nextHeaders.delete("authorization");
      }

      const becomesGet =
        (response.status === 303 && !["GET", "HEAD"].includes(request.method)) ||
        ([301, 302].includes(response.status) && request.method === "POST");

      if (becomesGet) {
        nextHeaders.delete("content-type");
      }

      request = new Request(next, {
        method: becomesGet ? "GET" : request.method,
        headers: nextHeaders,
        body:
          becomesGet || ["GET", "HEAD"].includes(request.method)
            ? null
            : await request.clone().arrayBuffer(),
        credentials: requestCredentials,
      });
    }

    throw new Error("Too many redirects");
  };
}
