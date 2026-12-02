import { createMcpProtectedRequestHandler, requireMcpAuth } from "@better-auth/mcp";
import type { betterAuth } from "better-auth";
import { createInsufficientScopeError } from "better-auth/oauth2";
import type { jwt } from "better-auth/plugins";
import { errors, type JWTVerifyOptions } from "jose";

const path = "/__test/mcp";
const issuer = "https://issuer.fixture.test/mcp";
const audience = "https://mcp.fixture.test/mcp/";
const policy = { requiredScopes: ["mcp:read"], challengeScopes: ["mcp:read", "mcp:write"] };

type McpAuth = ReturnType<typeof betterAuth<{ plugins: [ReturnType<typeof jwt>] }>>;

export function mcpAdmissionFixture(createAuth: () => McpAuth, baseURL: string) {
  let auth = createAuth();
  const operation = (request: Request, claims: Record<string, unknown>) => {
    if (new URL(request.url).searchParams.has("write")) {
      throw createInsufficientScopeError(["mcp:write"], "Writing needs additional access");
    }
    return Response.json({ client: claims.client_id, subject: claims.sub, scope: claims.scope });
  };
  const createLocal = () =>
    requireMcpAuth(auth, operation, { ...policy, issuer, resource: audience });
  let local = createLocal();
  let admissionRun = 0;
  const remote = (request: Request) =>
    createMcpProtectedRequestHandler(
      {
        ...policy,
        issuer,
        audience,
        jwksUrl: `${baseURL}${path}/jwks?run=${admissionRun}`,
        remoteVerify: {
          introspectUrl: `${baseURL}${path}/introspect`,
          clientId: "mcp-resource",
          clientSecret: "fixture-secret",
        },
      },
      operation,
    )(request);
  const cached = (request: Request) =>
    createMcpProtectedRequestHandler(
      { issuer, audience, jwksUrl: `${baseURL}${path}/cache/jwks?run=${admissionRun}` },
      operation,
    )(request);
  let outageRun = 0;
  let failedFetchesReleased = Promise.withResolvers<void>();
  let outageRequests = 0;
  let outageFetches = 0;
  let keyServiceOnline = false;
  let jwksFetches = 0;
  return async (request: Request): Promise<Response | undefined> => {
    switch (new URL(request.url).pathname) {
      case "/api/auth/__test/mcp-cache-aging":
        return cacheAging(
          await auth.api.signJWT({
            body: { payload: { iss: issuer, aud: audience, azp: "fixture-client" } },
          }),
          await auth.api.getJwks(),
          request.url,
        );
      case "/api/auth/__test/mcp-key-selection":
        if (request.method === "POST") {
          const cases = (await request.json()) as { mode: string; token: string; key: object }[];
          return Response.json(
            await Promise.all(
              cases.map(({ mode, token, key }) =>
                observeKeySelection(request.url, mode, token, [key]),
              ),
            ),
          );
        }
        return keySelection(
          await auth.api.signJWT({
            body: { payload: { iss: issuer, aud: audience, azp: "fixture-client", sub: "member" } },
          }),
          await auth.api.getJwks(),
          request.url,
        );
      case "/api/auth/__test/mcp-jwt-options": {
        const cases = (await request.json()) as {
          mode: string;
          policy: string;
          token: string;
          key: object;
          critical?: string[];
        }[];
        const result = [];
        for (const { mode, policy, token, key, critical } of cases) {
          const options = jwtOptions(policy);
          if (critical) options.crit = Object.fromEntries(critical.map((name) => [name, true]));
          result.push(await observeKeySelection(request.url, mode, token, [key], options));
        }
        return Response.json(result);
      }
      case `${path}/local`:
        return local(request);
      case `${path}/remote`:
        return remote(request);
      case `${path}/prepare`:
        admissionRun++;
        // The reset drops JWT rows, and the in-process JWKS cache keys by adapter.
        auth = createAuth();
        local = createLocal();
        return Response.json({ prepared: true });
      case `${path}/cache/first`:
      case `${path}/cache/second`:
        return cached(request);
      case `${path}/cache/jwks`:
        jwksFetches++;
        return Response.json(await auth.api.getJwks());
      case `${path}/cache/count`:
        return Response.json({ fetches: jwksFetches });
      case `${path}/outage/prepare`:
        failedFetchesReleased.resolve();
        failedFetchesReleased = Promise.withResolvers<void>();
        keyServiceOnline = false;
        outageRequests = 0;
        outageFetches = 0;
        outageRun++;
        return Response.json({ prepared: true });
      case `${path}/outage`: {
        outageRequests++;
        const outage = createMcpProtectedRequestHandler(
          { issuer, audience, jwksUrl: `${baseURL}${path}/outage/jwks?run=${outageRun}` },
          operation,
        );
        try {
          return await outage(request);
        } catch (error) {
          if (error instanceof Error && error.message.startsWith("Jwks failed:")) {
            return Response.json({ code: "KEY_SERVICE_UNAVAILABLE" }, { status: 503 });
          }
          throw error;
        }
      }
      case `${path}/outage/jwks`:
        outageFetches++;
        if (!keyServiceOnline) {
          await failedFetchesReleased.promise;
          return Response.json({ message: "Key service temporarily unavailable" }, { status: 503 });
        }
        return Response.json(await auth.api.getJwks());
      case `${path}/outage/status`:
        return Response.json({ requests: outageRequests, fetches: outageFetches });
      case `${path}/outage/release`:
        failedFetchesReleased.resolve();
        return Response.json({ released: true });
      case `${path}/outage/restore`:
        keyServiceOnline = true;
        return Response.json({ restored: true });
      case `${path}/sign`:
        return Response.json(await auth.api.signJWT({ body: { payload: await request.json() } }));
      case `${path}/jwks`:
        return Response.json(await auth.api.getJwks());
      case `${path}/introspect`: {
        const parameters = new URLSearchParams(await request.text());
        if (
          parameters.get("client_id") !== "mcp-resource" ||
          parameters.get("client_secret") !== "fixture-secret" ||
          parameters.get("token_type_hint") !== "access_token"
        ) {
          return Response.json({ message: "invalid introspection request" }, { status: 400 });
        }
        if (parameters.get("token") !== "opaque-active") {
          return Response.json({ active: false });
        }
        return Response.json({
          active: true,
          iss: issuer,
          aud: audience,
          client_id: "introspected-client",
          sub: "introspected-subject",
          scope: "mcp:read",
        });
      }
      default:
        return undefined;
    }
  };
}

async function keySelection(signed: { token: string }, jwks: { keys: object[] }, url: string) {
  const [key] = jwks.keys;
  if (!key) throw new Error("Missing fixture signing key");
  const cases = {
    single: [key],
    ambiguous: [key, key],
    duplicateOperations: [{ ...key, key_ops: ["verify", "verify"] }, key],
    malformedOperations: [{ ...key, key_ops: ["verify", 7] }, key],
    missingVerify: [{ ...key, key_ops: ["sign"] }],
  };
  const result = [];
  for (const [mode, keys] of Object.entries(cases)) {
    result.push(await observeKeySelection(url, mode, signed.token, keys));
  }
  return Response.json(result);
}

function jwtOptions(policy: string): JWTVerifyOptions {
  const options: JWTVerifyOptions = {
    currentDate: new Date(1_800_000_000_000),
    requiredClaims: ["present"],
    subject: "member",
    algorithms: ["EdDSA"],
    typ: "at+jwt",
    clockTolerance: 5,
    maxTokenAge: 60,
  };
  switch (policy) {
    case "standard":
      break;
    case "without-age":
      delete options.maxTokenAge;
      break;
    case "media-type":
      options.typ = "example/a";
      break;
    case "negative-tolerance":
      options.clockTolerance = -2;
      break;
    case "nonfinite-tolerance":
      options.clockTolerance = NaN;
      break;
    case "nonfinite-age":
      options.maxTokenAge = Infinity;
      break;
    case "deny-algorithm":
      options.algorithms = ["ES256"];
      break;
    default:
      throw new Error(`Unknown JWT fixture policy ${policy}`);
  }
  return options;
}

async function observeKeySelection(
  url: string,
  mode: string,
  token: string,
  keys: object[],
  jwtVerifyOptions?: JWTVerifyOptions,
) {
  const handler = createMcpProtectedRequestHandler(
    { issuer, audience, jwtVerifyOptions, jwksFetch: async () => ({ keys }) },
    () => new Response(null, { status: 204 }),
  );
  try {
    const request = new Request(url, { headers: { authorization: `Bearer ${token}` } });
    const response = await handler(request);
    const body =
      response.status === 401
        ? ((await response.json()) as { error?: { message?: string } })
        : null;
    return {
      mode,
      status: response.status,
      invalid: response.headers.get("www-authenticate")?.includes('error="invalid_token"') ?? false,
      message: body?.error?.message ?? null,
    };
  } catch (error) {
    const unsupportedUsage =
      error instanceof DOMException &&
      error.name === "SyntaxError" &&
      error.message.startsWith("Unsupported key usage for");
    if (!(error instanceof errors.JWKSMultipleMatchingKeys) && !unsupportedUsage) throw error;
    return { mode, status: 500, invalid: false, message: null };
  }
}

async function cacheAging(signed: { token: string }, jwks: { keys: object[] }, url: string) {
  const [encoded, claims, signature] = signed.token.split(".");
  const header = JSON.parse(Buffer.from(encoded!, "base64url").toString("utf8"));
  header.kid = "unavailable-kid";
  const unknown = [
    Buffer.from(JSON.stringify(header)).toString("base64url"),
    claims,
    signature,
  ].join(".");
  let online = true;
  let fetches = 0;
  let now = Date.now();
  const handler = createMcpProtectedRequestHandler(
    {
      issuer,
      audience,
      jwksCacheKey: {},
      async jwksFetch() {
        fetches++;
        if (!online) throw new Error("JWKS fetch failed");
        return jwks;
      },
    },
    () => new Response(null, { status: 204 }),
  );
  const timestamps = [
    ["warm", 0, true, signed.token],
    ["fresh", 299_999, false, signed.token],
    ["firstExpired", 1, false, signed.token],
    ["cooldown", 1, false, signed.token],
    ["unknownDuringCooldown", 0, false, unknown],
    ["beforeRetry", 29_998, false, signed.token],
    ["recover", 1, true, signed.token],
    ["maximumStale", 600_000, false, signed.token],
  ] as const;
  const results = [];
  const originalNow = Date.now;
  Date.now = () => now;
  try {
    for (const [phase, elapsed, available, token] of timestamps) {
      now += elapsed;
      online = available;
      const request = new Request(url, { headers: { authorization: `Bearer ${token}` } });
      let status;
      try {
        status = (await handler(request)).status;
      } catch (error) {
        if (!(error instanceof Error) || error.message !== "JWKS fetch failed") throw error;
        status = 503;
      }
      results.push({ phase, status, fetches });
    }
  } finally {
    Date.now = originalNow;
  }
  return Response.json(results);
}
