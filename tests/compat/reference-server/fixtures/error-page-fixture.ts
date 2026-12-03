import { betterAuth, type BetterAuthOptions } from "better-auth";

export async function errorPageFixture(request: Request, base: BetterAuthOptions) {
  const { style, destination, queries } = (await request.json()) as {
    style?: NonNullable<BetterAuthOptions["onAPIError"]>["customizeDefaultErrorPage"];
    destination?: string;
    queries: string[];
  };
  const auth = betterAuth({
    baseURL: base.baseURL,
    basePath: "/api/auth",
    secret: base.secret,
    logger: { disabled: true },
    rateLimit: { enabled: false },
    onAPIError: { customizeDefaultErrorPage: style, errorURL: destination },
  });
  const results = [];
  for (const query of queries) {
    const url = new URL("/api/auth/error", String(base.baseURL));
    url.search = query;
    const response = await auth.handler(new Request(url));
    results.push({
      status: response.status,
      location: response.headers.get("location"),
      contentType: response.headers.get("content-type"),
      html: await response.text(),
    });
  }
  return Response.json(results);
}
