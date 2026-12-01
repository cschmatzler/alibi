import { cimd } from "@better-auth/cimd";
import { oauthProvider } from "@better-auth/oauth-provider";
import { betterAuth, type BetterAuthOptions } from "better-auth";
import { jwt } from "better-auth/plugins";

const prefix = "/__test/profiles/cimd/api/auth";
const redirect = "https://cimd-client.example/callback";

export function cimdDiscoveryFixture(options: BetterAuthOptions) {
  const requests = new Map<string, { etag: string | null; redirect: RequestRedirect }[]>();
  const events = new Map<string, string[]>();
  const record = (id: string, event: string) => {
    const previous = events.get(id) ?? [];
    if (!events.has(id)) events.set(id, previous);
    previous.push(event);
  };
  const auth = betterAuth({
    ...options,
    basePath: prefix,
    plugins: [
      jwt(),
      oauthProvider({
        loginPage: "/login",
        consentPage: "/consent",
        scopes: ["openid"],
      }),
      cimd({
        metadataStaleIfError: 300,
        metadataFetchPolicy: { minimumFetchInterval: 0 },
        isMetadataDocumentUrlAllowed: (id) => !id.endsWith("/policy-denied"),
        async fetchClientMetadataResource(id, options) {
          const trail = requests.get(id) ?? [];
          if (!requests.has(id)) requests.set(id, trail);
          const etag = options.headers.get("if-none-match");
          trail.push({ etag, redirect: options.redirect });
          if (id.endsWith("/cached")) await new Promise((resolve) => setTimeout(resolve, 120));
          const transient = id.endsWith("/transient") && trail.length > 1;
          const terminal = id.endsWith("/terminal") && trail.length === 2;
          if (transient || (id.endsWith("/terminal") && trail.length > 2)) {
            return new Response(null, { status: 503 });
          }
          const headers = new Headers({
            ETag: '"cimd-revision"',
            "Cache-Control": id.endsWith("/cached") ? "max-age=300" : "no-cache",
          });
          switch (new URL(id).pathname) {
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
          if (etag && id.endsWith("/revalidated")) {
            return new Response(null, { status: 304, headers });
          }
          return Response.json(
            {
              client_id: id.endsWith("/invalid") || terminal ? "https://wrong.example/client" : id,
              client_name: "CIMD App",
              redirect_uris: [redirect],
              token_endpoint_auth_method: "none",
              scope: "openid",
            },
            { headers },
          );
        },
        onClientCreated: ({ clientMetadataDocument }) =>
          record(clientMetadataDocument.client_id, "created"),
        onClientRefreshed: ({ clientMetadataDocument }) =>
          record(clientMetadataDocument.client_id, "refreshed"),
      }),
    ],
  });
  return async (request: Request, url: URL): Promise<Response | undefined> => {
    if (url.pathname.startsWith(`${prefix}/`)) return auth.handler(request);
    if (url.pathname !== "/__test/cimd/discovery-state") return;
    const id = url.searchParams.get("clientId")!;
    const context = await auth.$context;
    const row = await context.adapter.findOne({
      model: "oauthClient",
      where: [{ field: "clientId", value: id }],
    });
    return Response.json({
      stored: row !== null,
      requests: requests.get(id) ?? [],
      events: events.get(id) ?? [],
    });
  };
}
