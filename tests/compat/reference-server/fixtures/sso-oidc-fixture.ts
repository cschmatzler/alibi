import { createHash, randomUUID, sign, verify } from "node:crypto";
import { readFile as readFixtureFile } from "node:fs/promises";

import { serveFixture } from "../http.ts";
export async function ssoOidcFixture() {
  let email = "sso-employee@example.test";
  let idTokenCase = "none";
  let discoveryCase = "valid";
  let profile: Record<string, unknown> | null = null;
  const codes = new Map<
    string,
    { challenge: string; email: string; tokenCase: string; profile: Record<string, unknown> | null }
  >();
  const tokens = new Map<string, Record<string, unknown>>();
  const exchanges: any[] = [];
  let tokenPause: Promise<void> | null = null;
  let releaseToken: (() => void) | null = null;
  const server = await serveFixture({
    port: 0,
    hostname: "127.0.0.1",
    async fetch(request) {
      const url = new URL(request.url);
      const redirectStatus = /^\/redirect\/(3[0-9]{2})$/.exec(url.pathname);
      if (redirectStatus) {
        return new Response(null, {
          status: Number(redirectStatus[1]),
          headers: { location: "/userinfo" },
        });
      }
      if (url.pathname.startsWith("/failure/")) {
        const cases: Record<string, [number, unknown]> = {
          "nested-description": [
            429,
            {
              error: { error_description: "Nested description", message: "Nested message" },
              error_description: "Outer description",
              message: "Outer message",
              statusText: "Provided status",
            },
          ],
          "outer-description": [
            400,
            {
              error: { message: "Nested message" },
              error_description: "Outer description",
            },
          ],
          "nested-message": [
            400,
            {
              error: { message: "Nested message" },
              message: "Outer message",
            },
          ],
          status: [503, { error: "Provider error", statusText: "Provided status" }],
          "userinfo-message": [
            401,
            {
              message: "Profile access refused",
              error_description: "OAuth description",
            },
          ],
          empty: [200, null],
        };
        const selected = cases[url.pathname.slice("/failure/".length)];
        return selected
          ? Response.json(selected[1], { status: selected[0] })
          : new Response(null, { status: 404 });
      }
      if (url.pathname === "/.well-known/openid-configuration") {
        switch (discoveryCase) {
          case "timeout":
            return new Response(null, { status: 408 });
          case "not-found":
            return new Response(null, { status: 404 });
          case "unavailable":
            return new Response(null, { status: 503 });
          case "no-content":
            return new Response(null, { status: 204 });
          case "redirect":
            return new Response(null, { status: 302, headers: { location: "/authorize" } });
          case "empty":
            return new Response("");
          case "whitespace":
            return new Response(" \n");
          case "null":
            return Response.json(null);
          case "false":
            return Response.json(false);
          case "zero":
            return Response.json(0);
          case "empty-string":
            return Response.json("");
          case "string":
            return Response.json("document");
          case "malformed":
            return new Response("{", { headers: { "content-type": "application/json" } });
          case "empty-array":
            return Response.json([]);
          case "empty-object":
            return Response.json({});
        }
        const document: any = {
          issuer: url.origin,
          authorization_endpoint: "/authorize",
          token_endpoint: "/token",
          jwks_uri: "/jwks",
          userinfo_endpoint: "/userinfo",
          token_endpoint_auth_methods_supported: ["client_secret_basic", "client_secret_post"],
        };
        if (discoveryCase === "missing") delete document.jwks_uri;
        if (discoveryCase === "issuer") document.issuer = "https://wrong-issuer.example.test";
        if (discoveryCase === "issuer-trailing-slash") {
          document.issuer = "https://wrong-issuer.example.test/";
        }
        if (discoveryCase === "numeric-issuer") document.issuer = 7;
        if (discoveryCase === "userinfo-null") document.userinfo_endpoint = null;
        if (discoveryCase === "userinfo-empty") document.userinfo_endpoint = "";
        if (discoveryCase === "userinfo-false") document.userinfo_endpoint = false;
        if (discoveryCase === "userinfo-zero") document.userinfo_endpoint = 0;
        if (discoveryCase === "userinfo-array")
          document.userinfo_endpoint = [`${url.origin}/userinfo`];
        if (discoveryCase === "relative-endpoints") {
          document.issuer = `${url.origin}/tenant/`;
          document.token_endpoint = "token";
          document.authorization_endpoint = "/authorize";
          document.jwks_uri = "///keys";
          document.userinfo_endpoint = "../userinfo?format=json#profile";
          document.revocation_endpoint = "revoke";
          document.end_session_endpoint = "/logout";
          document.introspection_endpoint = "inspect";
        }
        if (discoveryCase === "false-fields") {
          document.authorization_endpoint = "";
          document.token_endpoint = false;
          document.jwks_uri = 0;
        }
        if (discoveryCase === "scope-metadata") {
          document.scopes_supported = ["openid", "profile", "email"];
          document.token_endpoint_auth_methods_supported = ["private_key_jwt"];
        }
        if (discoveryCase === "post-auth") {
          document.token_endpoint_auth_methods_supported = ["client_secret_post"];
        }
        if (discoveryCase === "string-post-auth") {
          document.token_endpoint_auth_methods_supported = "private_key_jwt client_secret_post";
        }
        if (discoveryCase === "string-basic-auth") {
          document.token_endpoint_auth_methods_supported = "client_secret_post client_secret_basic";
        }
        if (discoveryCase === "empty-auth-methods") {
          document.token_endpoint_auth_methods_supported = { length: 0 };
        }
        if (discoveryCase === "malformed-auth-methods") {
          document.token_endpoint_auth_methods_supported = { length: "0" };
        }
        if (discoveryCase === "unknown-auth") {
          document.token_endpoint_auth_methods_supported = ["unspecified"];
          delete document.userinfo_endpoint;
        }
        if (discoveryCase === "bom") return new Response("\uFEFF" + JSON.stringify(document));
        if (discoveryCase === "binary")
          return new Response(JSON.stringify(document), {
            headers: { "content-type": "application/octet-stream" },
          });
        return Response.json(document);
      }
      if (url.pathname === "/authorize" || url.pathname === "/oauth/authorize") {
        if (
          url.searchParams.get("client_id") !== "enterprise-client" ||
          url.searchParams.get("code_challenge_method") !== "S256"
        ) {
          return new Response(null, { status: 400 });
        }
        const challenge = url.searchParams.get("code_challenge");
        const redirect = url.searchParams.get("redirect_uri");
        if (!challenge || !redirect) return new Response(null, { status: 400 });
        const code = randomUUID();
        codes.set(code, { challenge, email, tokenCase: idTokenCase, profile });
        const callback = new URL(redirect);
        callback.searchParams.set("code", code);
        callback.searchParams.set("state", url.searchParams.get("state") ?? "");
        return new Response(null, { status: 302, headers: { location: callback.toString() } });
      }
      if (
        url.pathname === "/token" ||
        url.pathname === "/token-jwt" ||
        url.pathname === "/token-basic" ||
        url.pathname === "/oauth/token"
      ) {
        const form = Object.fromEntries(new URLSearchParams(await request.text()));
        exchanges.push({ authorization: request.headers.get("authorization"), form });
        const stored = codes.get(form.code);
        codes.delete(form.code);
        const authenticated =
          url.pathname === "/token-jwt"
            ? request.headers.get("authorization") === null &&
              !Object.hasOwn(form, "client_secret") &&
              form.client_id === "enterprise-client" &&
              form.client_assertion_type ===
                "urn:ietf:params:oauth:client-assertion-type:jwt-bearer" &&
              (await verifyClientAssertion(form.client_assertion!, url.toString()))
            : url.pathname === "/token-basic"
              ? request.headers.get("authorization") ===
                "Basic ZW50ZXJwcmlzZS1jbGllbnQ6cCU0MHNzK3dvcmQrJTNBKyVGMCU5RiU5NCU5MSUyQiUyMSo="
              : request.headers.get("authorization") ===
                  "Basic ZW50ZXJwcmlzZS1jbGllbnQ6c3RvcmVkLXNlY3JldA==" ||
                (url.pathname === "/oauth/token" &&
                  form.client_id === "enterprise-client" &&
                  form.client_secret === "stored-secret");
        if (
          !authenticated ||
          !stored ||
          createHash("sha256")
            .update(form.code_verifier ?? "")
            .digest("base64url") !== stored.challenge
        ) {
          return Response.json({ error: "invalid_grant" }, { status: 400 });
        }
        if (tokenPause) await tokenPause;
        const token = randomUUID();
        const grantedProfile = stored.profile ?? {
          sub: "employee-subject",
          email: stored.email,
          email_verified: true,
          name: "SSO employee",
        };
        tokens.set(token, grantedProfile);
        const output: any = {
          access_token: token,
          token_type: "Bearer",
          expires_in: 3600,
          scope: "openid email",
        };
        if (stored.tokenCase !== "none") {
          output.id_token = await signedIdToken(
            url.origin,
            stored.email,
            stored.tokenCase,
            grantedProfile,
          );
        }
        if (stored.tokenCase === "grant-array") {
          output.scope = [" profile ", "", 2, "email", "\tcalendar\n"];
          output.expires_in = 90.125;
          output.refresh_token_expires_in = "360.25";
        }
        if (stored.tokenCase === "grant-spaces") {
          output.scope = "\u00a0openid\t email\r\nprofile\uFEFF";
          output.expires_in = -2.25;
          output.refresh_token_expires_in = 0;
        }
        if (stored.tokenCase === "grant-id-only") delete output.access_token;
        if (stored.tokenCase === "grant-no-scope" || stored.tokenCase === "grant-id-only") {
          delete output.scope;
          delete output.expires_in;
        }
        return Response.json(output);
      }
      if (url.pathname === "/jwks") {
        return Response.json(
          JSON.parse(
            await readFixtureFile(
              new URL("../../../fixtures/one-tap/jwks.json", import.meta.url),
              "utf8",
            ),
          ),
        );
      }
      if (url.pathname === "/userinfo" || url.pathname === "/api/v4/user") {
        const token = request.headers.get("authorization")?.replace(/^Bearer /, "");
        const user = token ? tokens.get(token) : undefined;
        return user ? Response.json(user) : new Response(null, { status: 401 });
      }
      return new Response(null, { status: 404 });
    },
  });
  server.unref();
  return {
    base: `http://127.0.0.1:${server.port}`,
    setProfile(value: Record<string, unknown> | null) {
      profile = value;
    },
    setDiscoveryCase(value: string) {
      discoveryCase = value;
    },
    setIdTokenCase(value: string) {
      idTokenCase = value;
    },
    setEmail(value: string) {
      email = value;
    },
    clearExchanges() {
      exchanges.length = 0;
    },
    exchanges() {
      return [...exchanges];
    },
    pauseToken(paused: boolean) {
      releaseToken?.();
      releaseToken = null;
      tokenPause = paused ? new Promise<void>((resolve) => (releaseToken = resolve)) : null;
    },
  };
}

async function signedIdToken(
  issuer: string,
  email: string,
  tokenCase: string,
  profile: Record<string, unknown>,
) {
  const now = Math.floor(Date.now() / 1000);
  const claims: any = {
    iss: issuer,
    aud: "enterprise-client",
    sub: "employee-subject",
    email,
    email_verified: true,
    name: "SSO employee",
    iat: now,
    exp: now + 3600,
  };
  Object.assign(claims, profile);
  if (tokenCase === "issuer") claims.iss = "https://wrong-issuer.example.test";
  if (tokenCase === "audience") claims.aud = "other-client";
  if (tokenCase === "expired") claims.exp = now - 3600;
  if (tokenCase === "authorized-party") claims.azp = "other-client";
  if (tokenCase === "multi-audience" || tokenCase === "valid-multi-audience") {
    claims.aud = ["enterprise-client", "other-client"];
    if (tokenCase === "valid-multi-audience") claims.azp = "enterprise-client";
  }
  if (tokenCase === "subject") delete claims.sub;
  if (tokenCase === "empty-subject") claims.sub = "";
  if (tokenCase === "missing-exp") delete claims.exp;
  if (tokenCase === "missing-iat") delete claims.iat;
  if (tokenCase === "skewed-expiry") claims.exp = now - 10;
  if (tokenCase === "userinfo-mismatch") claims.sub = "other-subject";
  const privateKey = await readFixtureFile(
    new URL(
      tokenCase === "signature"
        ? "../../../fixtures/one-tap/wrong-private-key.pem"
        : "../../../fixtures/one-tap/private-key.pem",
      import.meta.url,
    ),
    "utf8",
  );
  const header = Buffer.from(
    JSON.stringify({ alg: "RS256", typ: "JWT", kid: "one-tap-local-rs256" }),
  ).toString("base64url");
  const payload = Buffer.from(JSON.stringify(claims)).toString("base64url");
  const data = `${header}.${payload}`;
  return `${data}.${sign("RSA-SHA256", Buffer.from(data), privateKey).toString("base64url")}`;
}

async function verifyClientAssertion(token: string, audience: string) {
  try {
    const parts = token.split(".");
    if (parts.length !== 3) return false;
    const header = JSON.parse(Buffer.from(parts[0]!, "base64url").toString());
    const claims = JSON.parse(Buffer.from(parts[1]!, "base64url").toString());
    const now = Math.floor(Date.now() / 1000);
    if (
      header.alg !== "RS256" ||
      header.typ !== "JWT" ||
      header.kid !== "sso-key" ||
      claims.iss !== "enterprise-client" ||
      claims.sub !== "enterprise-client" ||
      claims.aud !== audience ||
      claims.iat > now + 2 ||
      claims.iat < now - 5 ||
      claims.exp !== claims.iat + 120 ||
      !/^[-0-9a-f]{36}$/.test(claims.jti)
    ) {
      return false;
    }
    const cert = await readFixtureFile(
      new URL("../../fixtures/salesforce-transport/leaf.pem", import.meta.url),
      "utf8",
    );
    return verify(
      "RSA-SHA256",
      Buffer.from(`${parts[0]}.${parts[1]}`),
      cert,
      Buffer.from(parts[2]!, "base64url"),
    );
  } catch {
    return false;
  }
}
