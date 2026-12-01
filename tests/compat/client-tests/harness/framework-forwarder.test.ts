import { expect, test } from "vitest";

import { createAlibiHandler } from "../../../../packages/frameworks/index.mjs";

test("the framework forwarder uses the configured upstream and preserves public auth transport", async () => {
  const cookies = ["first=one; Path=/", "second=two; Path=/; HttpOnly"];
  const seen: Request[] = [];
  const handler = createAlibiHandler("http://alibi.internal:3200/", {
    getClientIP: () => "192.0.2.10",
    fetch: async (target) => {
      expect(target).toBeInstanceOf(Request);
      const request = target as Request;
      expect(await request.clone().text()).toBe('{"name":"A+B"}');
      seen.push(request);
      const headers = new Headers({
        location: "https://app.example.test/signed-in?q=A%2BB",
        connection: "x-origin-only",
        "x-origin-only": "fixture",
      });
      for (const cookie of cookies) headers.append("set-cookie", cookie);
      return new Response(null, { status: 303, headers });
    },
  });
  const response = await handler(
    new Request("https://app.example.test/api/auth/next?q=A%2BB", {
      method: "POST",
      headers: {
        origin: "https://app.example.test",
        "content-type": "application/json",
        connection: "x-hop",
        "x-hop": "fixture",
        forwarded: "for=192.0.2.42;proto=http;host=elsewhere.invalid",
        "x-forwarded-host": "elsewhere.invalid",
        "x-forwarded-proto": "http",
        "x-forwarded-for": "192.0.2.42",
        "x-real-ip": "192.0.2.42",
      },
      body: '{"name":"A+B"}',
    }),
  );
  expect(seen).toHaveLength(1);
  expect(seen[0]!.url).toBe("http://alibi.internal:3200/api/auth/next?q=A%2BB");
  expect(seen[0]!.method).toBe("POST");
  expect(seen[0]!.redirect).toBe("manual");
  expect(Object.fromEntries(seen[0]!.headers)).toEqual({
    "accept-encoding": "identity",
    "content-type": "application/json",
    host: "app.example.test",
    origin: "https://app.example.test",
    "x-forwarded-for": "192.0.2.10",
    "x-forwarded-host": "app.example.test",
    "x-forwarded-proto": "https",
  });
  expect(response.status).toBe(303);
  expect(response.headers.get("location")).toBe("https://app.example.test/signed-in?q=A%2BB");
  expect(response.headers.getSetCookie()).toEqual(cookies);
  expect(response.headers.has("x-origin-only")).toBe(false);
});
