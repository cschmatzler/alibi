import { createHash } from "node:crypto";

import { expect } from "vitest";

import { authProfilePath } from "../../../support/profiles";
import { compatScenario } from "../../../support/scenario";

const path = authProfilePath("electron");
const verifier = "v".repeat(43);
const challenge = createHash("sha256").update(verifier).digest("base64url");
const state = "electron-state";
const query = new URLSearchParams({ client_id: "electron", state, code_challenge: challenge });

function cookie(response: Response, name: string) {
  return response.headers.getSetCookie().find((value) => value.startsWith(`${name}=`));
}

function cookieValue(header: string) {
  return header.split(";", 1)[0]!.split("=").slice(1).join("=");
}

function verifyTransferCookie(response: Response, code: string) {
  const transferred = cookie(response, "better-auth.electron")!;
  expect(transferred).toBeDefined();
  expect(transferred).toContain("Max-Age=120");
  expect(transferred).not.toContain("HttpOnly");
  const encoded = decodeURIComponent(cookieValue(transferred));
  expect(JSON.parse(Buffer.from(encoded, "base64url").toString())).toEqual({
    identifier: code,
    state,
  });
}

compatScenario("Electron transfers sessions through a one-time PKCE code", async (ctx) => {
  const request = (relative: string, input?: unknown, session?: string) =>
    fetch(`${ctx.baseURL}${path}${relative}`, {
      method: input === undefined ? "GET" : "POST",
      headers:
        input === undefined
          ? undefined
          : {
              "content-type": "application/json",
              origin: new URL(ctx.baseURL).origin,
              ...(session ? { cookie: session } : {}),
            },
      body: input === undefined ? undefined : JSON.stringify(input),
      redirect: "manual",
    });
  const credentials = { email: ctx.uniqueEmail("electron"), password: "password123" };
  const probe = ctx.actor("electron-status", "electron");
  const available = await probe.fetch(`${ctx.baseURL}${path}/ok`);
  expect(available.status).toBe(200);
  const signup = await request(`/sign-up/email?${query}`, { ...credentials, name: "Electron" });
  expect(signup.status).toBe(200);
  const signedUp = (await signup.json()) as { token: string; electron_authorization_code: string };
  expect(signedUp.electron_authorization_code).toMatch(/^[a-zA-Z0-9]{32}$/);
  verifyTransferCookie(signup, signedUp.electron_authorization_code);
  const session = cookie(signup, "better-auth.session_token")!.split(";", 1)[0];
  const exchange = (token: string, overrides?: Record<string, string>) =>
    request("/electron/token", {
      token,
      state,
      code_verifier: verifier,
      ...overrides,
    });
  const transfer = (search: URLSearchParams = query, body: unknown = {}) =>
    request(`/electron/transfer-user?${search}`, body, session);
  const verifyError = async (response: Response, status: number, code: string) => {
    expect(response.status).toBe(status);
    const error: unknown = await response.json();
    expect(error).toMatchObject({ code });
    return error;
  };

  const raced = await Promise.all([
    exchange(signedUp.electron_authorization_code),
    exchange(signedUp.electron_authorization_code),
  ]);
  expect(raced.map((response) => response.status).sort()).toEqual([200, 404]);
  const winner = raced.find((response) => response.status === 200)!;
  const exchanged = (await winner.json()) as { user: { email: string }; token: string };
  expect(exchanged.user.email).toBe(credentials.email);
  expect(exchanged.token).not.toBe(signedUp.token);
  expect(cookie(winner, "better-auth.session_token")).toContain("HttpOnly");
  const replay = await verifyError(
    raced.find((response) => response.status === 404)!,
    404,
    "INVALID_TOKEN",
  );

  const issued = await transfer(query, { callbackURL: "/desktop" });
  expect(issued.status).toBe(200);
  const { electron_authorization_code: code, ...redirect } = (await issued.json()) as {
    electron_authorization_code: string;
    redirect: boolean;
    url: string;
  };
  expect(redirect).toEqual({ redirect: true, url: "/desktop" });
  verifyTransferCookie(issued, code);
  const wrongVerifier = await verifyError(
    await exchange(code, { code_verifier: "wrong" }),
    400,
    "INVALID_CODE_VERIFIER",
  );
  const burned = await verifyError(await exchange(code), 404, "INVALID_TOKEN");
  const wrongClient = await verifyError(
    await transfer(new URLSearchParams({ ...Object.fromEntries(query), client_id: "other" })),
    400,
    "INVALID_CLIENT_ID",
  );

  const later = await transfer();
  expect(later.status).toBe(200);
  const pending = (await later.json()) as { electron_authorization_code: string };
  expect((await request("/sign-out", {}, session)).status).toBe(200);
  const revoked = await verifyError(
    await exchange(pending.electron_authorization_code),
    404,
    "INVALID_TOKEN",
  );

  const authorization = await request(
    `/electron/init-oauth-proxy?${new URLSearchParams({ provider: "github", state, code_challenge: challenge })}`,
  );
  expect(authorization.status).toBe(302);
  const location = new URL(authorization.headers.get("location")!);
  expect(location.origin + location.pathname).toBe("https://github.com/login/oauth/authorize");
  expect(location.searchParams.get("client_id")).toBe("electron-client");
  expect(cookie(authorization, "better-auth.transfer_token")).toContain("Max-Age=300");

  return { replay, redirect, wrongVerifier, burned, wrongClient, revoked };
});

compatScenario(
  "Electron checks source sessions within the configured database limit",
  async (ctx) => {
    const origin = new URL(ctx.baseURL).origin;
    const post = (route: string, body: unknown, session?: string) =>
      fetch(`${ctx.baseURL}${path}${route}`, {
        method: "POST",
        headers: {
          "content-type": "application/json",
          origin,
          ...(session ? { cookie: session } : {}),
        },
        body: JSON.stringify(body),
        redirect: "manual",
      });
    const probe = ctx.actor("electron-source-limit-status", "electron");
    expect((await probe.fetch(`${ctx.baseURL}${path}/ok`)).status).toBe(200);
    const email = ctx.uniqueEmail("electron-source-limit");
    const password = "password123";
    const first = await post("/sign-up/email", { email, password, name: "Electron" });
    expect(first.status).toBe(200);
    const second = await post("/sign-in/email", { email, password });
    expect(second.status).toBe(200);

    const issue = async (source: Response) => {
      const session = cookie(source, "better-auth.session_token")!.split(";", 1)[0]!;
      const response = await post(`/electron/transfer-user?${query}`, {}, session);
      expect(response.status).toBe(200);
      const body = (await response.json()) as { electron_authorization_code: string };
      verifyTransferCookie(response, body.electron_authorization_code);
      return body.electron_authorization_code;
    };
    const redeem = (token: string) =>
      post("/electron/token", { token, state, code_verifier: verifier });

    const rejected = await redeem(await issue(second));
    expect(rejected.status).toBe(404);
    const error: unknown = await rejected.json();
    expect(error).toMatchObject({ code: "INVALID_TOKEN" });
    const accepted = await redeem(await issue(first));
    expect(accepted.status).toBe(200);
    const result = (await accepted.json()) as { user: { email: string }; token: string };
    expect(result.user.email).toBe(email);
    expect(result.token).toMatch(/^[a-zA-Z0-9]{32}$/);
    expect(cookie(accepted, "better-auth.session_token")).toContain("HttpOnly");
    return { error, email: result.user.email, accepted: accepted.status };
  },
);
