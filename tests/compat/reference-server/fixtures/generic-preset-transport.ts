import type { IncomingMessage, ServerResponse } from "node:http";

const endpoints = {
  gumroad: ["api.gumroad.com", "/v2/user"],
  hubspot: ["api.hubapi.com", "/oauth/v1/access-tokens/fixture-access"],
  line: ["api.line.me", "/oauth2/v2.1/userinfo"],
  "microsoft-entra-id": ["graph.microsoft.com", "/oidc/userinfo"],
  patreon: ["www.patreon.com", "/api/oauth2/v2/identity"],
  slack: ["slack.com", "/api/openid.connect.userInfo"],
  yandex: ["login.yandex.ru", "/info"],
} as const;

type Preset = keyof typeof endpoints;
type ProfileInput = {
  provider: Preset;
  value?: unknown;
  text?: string;
  status?: number;
  contentType?: string;
  connectionFailure?: boolean;
};

export const presetTransportHosts = new Set<string>(Object.values(endpoints).map(([host]) => host));

export function genericPresetTransport() {
  let input: ProfileInput | undefined;
  const receipts: unknown[] = [];
  function matches(url: URL) {
    const endpoint = input && endpoints[input.provider];
    return (
      endpoint &&
      url.protocol === "https:" &&
      url.host === endpoint[0] &&
      url.pathname === endpoint[1]
    );
  }
  return {
    matches,
    serve(url: URL, request: IncomingMessage, response: ServerResponse) {
      if (!input || !matches(url)) {
        response.writeHead(404).end();
        return;
      }
      receipts.push({
        method: request.method,
        host: url.host,
        path: url.pathname,
        query: Object.fromEntries(url.searchParams),
        authorization: request.headers.authorization ?? null,
        contentType: request.headers["content-type"] ?? null,
      });
      if (input.connectionFailure) {
        response.destroy();
        return;
      }
      response.writeHead(input.status ?? 200, {
        "content-type": input.contentType ?? "application/json",
        connection: "close",
      });
      response.end(input.text ?? JSON.stringify(input.value ?? null));
    },
    reset() {
      input = undefined;
      receipts.length = 0;
    },
    async handle(request: Request) {
      const path = new URL(request.url).pathname;
      if (path === "/__test/generic-preset-transport/config")
        return Response.json({ status: true });
      if (path === "/__test/generic-preset-transport/receipts") return Response.json(receipts);
      if (path === "/__test/generic-preset-transport/control" && request.method === "POST") {
        const next = (await request.json()) as ProfileInput;
        if (!Object.hasOwn(endpoints, next.provider)) return new Response(null, { status: 400 });
        input = next;
        receipts.length = 0;
        return Response.json({ status: true });
      }
      return null;
    },
  };
}
