import { cimd, type CimdMetadataFetchPolicy } from "@better-auth/cimd";
import { oauthProvider } from "@better-auth/oauth-provider";
import { betterAuth, type BetterAuthOptions } from "better-auth";
import { jwt } from "better-auth/plugins";

const prefix = "/__test/profiles/cimd/api/auth";
const governorPrefix = "/__test/profiles/cimd-governor/api/auth";
const boundedPrefix = "/__test/profiles/cimd-bounded/api/auth";
const leasePrefix = "/__test/profiles/cimd-lease/api/auth";
const redirect = "https://cimd-client.example/callback";

export function cimdDiscoveryFixture(options: BetterAuthOptions) {
  const requests = new Map<
    string,
    { etag: string | null; redirect: RequestRedirect; lastModified?: string | null }[]
  >();
  const events = new Map<string, string[]>();
  const pending = new Map<string, () => void>();
  const delayedPolicies = new Set<string>();
  const record = (id: string, event: string) => {
    const previous = events.get(id) ?? [];
    if (!events.has(id)) events.set(id, previous);
    previous.push(event);
  };
  const build = (
    basePath: string,
    metadataFetchPolicy: CimdMetadataFetchPolicy,
    metadataStaleIfError?: number,
    maxCacheEntries?: number,
  ) =>
    betterAuth({
      ...options,
      basePath,
      plugins: [
        jwt(),
        oauthProvider({
          loginPage: "/login",
          consentPage: "/consent",
          scopes: ["openid"],
        }),
        cimd({
          metadataStaleIfError,
          metadataFetchPolicy,
          maxCacheEntries,
          async isMetadataDocumentUrlAllowed(id) {
            if (new URL(id).pathname.startsWith("/lease-hold") && !delayedPolicies.has(id)) {
              delayedPolicies.add(id);
              await new Promise<void>((resolve) => {
                pending.set(id, () => {
                  pending.delete(id);
                  resolve();
                });
              });
            }
            return !id.endsWith("/policy-denied");
          },
          async fetchClientMetadataResource(id, options) {
            const trail = requests.get(id) ?? [];
            if (!requests.has(id)) requests.set(id, trail);
            const path = new URL(id).pathname;
            const leaseDocument = path.startsWith("/lease-");
            const encoded = /^\/freshness\/([^/]+)$/.exec(path)?.[1];
            const plan = encoded
              ? (JSON.parse(Buffer.from(encoded, "base64url").toString()) as {
                  status?: number;
                  headers: Record<string, string>;
                }[])
              : undefined;
            const reply = plan?.[trail.length] ?? plan?.at(-1);
            const etag = options.headers.get("if-none-match");
            trail.push({
              etag,
              redirect: options.redirect,
              ...(plan ? { lastModified: options.headers.get("if-modified-since") } : {}),
            });
            if (id.endsWith("/cached")) await new Promise((resolve) => setTimeout(resolve, 120));
            if (id.endsWith("/hold") || id.endsWith("/hold-failure")) {
              await new Promise<void>((resolve, reject) => {
                options.signal?.throwIfAborted();
                const abort = () => {
                  pending.delete(id);
                  reject(options.signal?.reason);
                };
                options.signal?.addEventListener("abort", abort, { once: true });
                pending.set(id, () => {
                  options.signal?.removeEventListener("abort", abort);
                  pending.delete(id);
                  resolve();
                });
              });
            }
            const transient = id.endsWith("/transient") && trail.length > 1;
            const terminal = id.endsWith("/terminal") && trail.length === 2;
            if (
              id.endsWith("/hold-failure") ||
              transient ||
              (id.endsWith("/terminal") && trail.length > 2)
            ) {
              return new Response(null, { status: 503 });
            }
            const headers = new Headers(
              reply?.headers ?? {
                ETag: '"cimd-revision"',
                "Cache-Control":
                  id.endsWith("/cached") || leaseDocument ? "max-age=300" : "no-cache",
              },
            );
            switch (path) {
              case "/length-equal":
                headers.set("Content-Length", "5120");
                break;
              case "/length-large":
                headers.set("Content-Length", "+5121 bytes");
                break;
              case "/length-negative":
                headers.set("Content-Length", "-6000");
                break;
            }
            if (reply?.status || (etag && id.endsWith("/revalidated"))) {
              return new Response(null, { status: reply?.status ?? 304, headers });
            }
            const document = {
              client_id: id.endsWith("/invalid") || terminal ? "https://wrong.example/client" : id,
              client_name: leaseDocument ? `Lease revision ${trail.length}` : "CIMD App",
              redirect_uris: [redirect],
              token_endpoint_auth_method: "none",
              scope: "openid",
            };
            if (!path.startsWith("/parse-")) return Response.json(document, { headers });
            let body = Buffer.from(JSON.stringify(document));
            headers.set("Content-Type", "application/json");
            switch (path) {
              case "/parse-bom":
                body = Buffer.concat([Buffer.from([0xef, 0xbb, 0xbf]), body]);
                break;
              case "/parse-invalid-utf8":
                body = Buffer.concat([
                  body.subarray(0, -1),
                  Buffer.from(',"client_name":"broken \xff"}', "latin1"),
                ]);
                break;
              case "/parse-nonfinite":
                body = Buffer.concat([body.subarray(0, -1), Buffer.from(',"ignored":1e400}')]);
                break;
              case "/parse-malformed":
                body = body.subarray(0, -1);
                break;
              case "/parse-suffix":
                headers.set("Content-Type", "Application/x._-v+JsOn\xa0; charset=utf-8");
                break;
              case "/parse-non-ascii-suffix":
                headers.set("Content-Type", "application/caf\xe9+json");
                break;
              case "/parse-non-whitespace":
                headers.set("Content-Type", "application/json\x85");
                break;
              case "/parse-duplicate-type":
                headers.append("Content-Type", "application/json");
                break;
            }
            return new Response(body, { headers });
          },
          onClientCreated: ({ clientMetadataDocument }) =>
            record(clientMetadataDocument.client_id, "created"),
          onClientRefreshed: ({ clientMetadataDocument }) =>
            record(clientMetadataDocument.client_id, "refreshed"),
        }),
      ],
    });
  const auth = build(prefix, { minimumFetchInterval: 0 }, 300);
  const governor = build(governorPrefix, {
    minimumFetchInterval: "30s",
    maximumConcurrentFetches: 2,
    maximumConcurrentFetchesPerOrigin: 1,
    maximumFetchesPerMinute: 4,
    maximumFetchesPerOriginPerMinute: 2,
  });
  const bounded = build(boundedPrefix, { minimumFetchInterval: 0 }, 300, 2);
  const lease = build(leasePrefix, { minimumFetchInterval: 0, maximumConcurrentFetches: 3 });
  return async (request: Request, url: URL): Promise<Response | undefined> => {
    if (url.pathname.startsWith(`${prefix}/`)) return auth.handler(request);
    if (url.pathname.startsWith(`${governorPrefix}/`)) return governor.handler(request);
    if (url.pathname.startsWith(`${boundedPrefix}/`)) return bounded.handler(request);
    if (url.pathname.startsWith(`${leasePrefix}/`)) return lease.handler(request);
    if (url.pathname === "/__test/cimd/release" && request.method === "POST") {
      const resume = pending.get(url.searchParams.get("clientId")!);
      resume?.();
      return Response.json({ released: resume !== undefined });
    }
    if (url.pathname !== "/__test/cimd/discovery-state") return;
    const id = url.searchParams.get("clientId")!;
    const context = await auth.$context;
    const row = await context.adapter.findOne<{ name?: string }>({
      model: "oauthClient",
      where: [{ field: "clientId", value: id }],
    });
    const path = new URL(id).pathname;
    return Response.json({
      stored: row !== null,
      requests: requests.get(id) ?? [],
      events: events.get(id) ?? [],
      ...(path.startsWith("/lease-") ? { policyWaiting: pending.has(id) } : {}),
      ...(path.startsWith("/lease-") || path.startsWith("/parse-")
        ? { clientName: row?.name ?? null }
        : {}),
    });
  };
}
