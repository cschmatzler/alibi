import { createHash, createHmac, generateKeyPairSync, hkdfSync, sign } from "node:crypto";

import { apiKey } from "@better-auth/api-key";
import { betterAuth } from "better-auth";
import { createAuthClient } from "better-auth/client";
import { adminClient } from "better-auth/client/plugins";
import { symmetricDecodeJWT, symmetricEncodeJWT } from "better-auth/crypto";
import { getMigrations } from "better-auth/db/migration";
import { admin } from "better-auth/plugins";
import { decodeProtectedHeader, EncryptJWT } from "jose";
import { expect, test } from "vitest";

import { createDatabase } from "../../reference-server/sqlite.ts";
import { compareValues } from "../support/compare";
import { jsonShape, normalizeClientValue } from "../support/normalize";

const context = {
  leftBaseURL: "http://localhost:3100",
  rightBaseURL: "http://localhost:3200",
  leftStartedAt: 0,
  rightStartedAt: 0,
};

test("OAuth token expiration follows the issuance request clock and retains the lifetime", () => {
  const response = (expiry: number, ttl = 3600, path = "/api/auth/oauth2/token") => ({
    traces: [
      {
        method: "POST",
        path,
        responseStatus: 200,
        responseBody: {
          access_token: "the-same-access-token",
          token_type: "Bearer",
          expires_in: ttl,
          expires_at: expiry,
        },
      },
    ],
  });
  const clocks = {
    ...context,
    leftRequestWindows: [{ startedAt: 10_900, finishedAt: 11_100, inputDates: {} }],
    rightRequestWindows: [{ startedAt: 80_000, finishedAt: 80_140, inputDates: {} }],
  };
  const left = response(3611);
  expect(compareValues(left, response(3680), clocks)).toEqual([]);
  expect(compareValues(left, response(3679), clocks)).toContainEqual({
    path: "traces.0.responseBody.expires_at",
    reason: "OAuth access-token expiration is outside its observed issuance window",
  });
  expect(compareValues(left, response(3681, 3601), clocks)).toContainEqual({
    path: "traces.0.responseBody.expires_in",
    reason: "value or type differs",
  });
  expect(
    compareValues(
      response(3611, 3600, "/api/auth/application-record"),
      response(3680, 3600, "/api/auth/application-record"),
      clocks,
    ),
  ).toContainEqual({
    path: "traces.0.responseBody.expires_at",
    reason: "value or type differs",
  });
});

test("OAuth error fragments normalize observed issuers but retain channels and all literal parameters", () => {
  const payload = (base: string) =>
    new URLSearchParams([
      ["error", "invalid_request"],
      ["error_description", "invalid prompt"],
      ["state", "caller-state"],
      ["iss", `${base}/api/auth`],
      ["id", "literal-id"],
      ["token", "literal-token"],
      ["extension_hint", "first"],
      ["extension_hint", "second"],
    ]);
  const redirect = (params: URLSearchParams) => ({
    url: `https://app.example.test/callback#${params}`,
  });
  const left = redirect(payload(context.leftBaseURL));
  const right = redirect(payload(context.rightBaseURL));
  expect(compareValues(left, right, context)).toEqual([]);

  for (const [key, value] of [
    ["error", "access_denied"],
    ["error_description", "different reason"],
    ["state", "unrelated-state"],
    ["id", "unrelated-id"],
    ["token", "unrelated-token"],
    ["iss", "https://foreign.example.test/api/auth"],
    ["iss", `${context.leftBaseURL}/api/auth`],
    ["iss", `${context.rightBaseURL}/other-issuer`],
    ["iss", "<server>/api/auth"],
  ]) {
    const changed = payload(context.rightBaseURL);
    changed.set(key!, value!);
    expect(compareValues(left, redirect(changed), context).length, key).toBeGreaterThan(0);
  }
  for (const changed of [
    new URLSearchParams([
      ...payload(context.rightBaseURL),
      ["iss", `${context.rightBaseURL}/api/auth`],
    ]),
    new URLSearchParams(
      [...payload(context.rightBaseURL)].filter(([name]) => name !== "error_description"),
    ),
    new URLSearchParams(
      [...payload(context.rightBaseURL)].map(([name, value]) => [
        name,
        name === "extension_hint" ? (value === "first" ? "second" : "first") : value,
      ]),
    ),
  ]) {
    expect(compareValues(left, redirect(changed), context).length).toBeGreaterThan(0);
  }
  expect(
    compareValues(
      left,
      { url: `https://app.example.test/callback?${payload(context.rightBaseURL)}` },
      context,
    ).length,
  ).toBeGreaterThan(0);
  expect(
    compareValues(
      { url: "https://app.example.test/callback#section" },
      { url: "https://app.example.test/callback#changed" },
      context,
    ).length,
  ).toBeGreaterThan(0);
  expect(
    compareValues(
      { url: `https://app.example.test/callback#iss=${encodeURIComponent(context.leftBaseURL)}` },
      { url: `https://app.example.test/callback#iss=${encodeURIComponent(context.rightBaseURL)}` },
      context,
    ).length,
  ).toBeGreaterThan(0);
});

test("identity bijection preserves cross-object relationships and token rotation", () => {
  const a = {
    user: { id: "alice" },
    session: { id: "left-session", userId: "alice", token: "a" },
    consent: { ba_pl: "left-session" },
    renewed: { token: "b" },
  };
  const b = {
    user: { id: "bob" },
    session: { id: "right-session", userId: "bob", token: "c" },
    consent: { ba_pl: "right-session" },
    renewed: { token: "d" },
  };
  expect(compareValues(a, b, context)).toEqual([]);
  expect(
    compareValues(a, { ...b, session: { ...b.session, userId: "wrong" } }, context).length,
  ).toBeGreaterThan(0);
  expect(compareValues(a, { ...b, renewed: { token: "c" } }, context).length).toBeGreaterThan(0);
  expect(
    compareValues(a, { ...b, consent: { ba_pl: "other-session" } }, context).length,
  ).toBeGreaterThan(0);
  expect(compareValues(a, { ...b, consent: { ba_pl: "" } }, context).length).toBeGreaterThan(0);
});

test("multi-team invitations preserve every ordered team identity", () => {
  const left = {
    teams: [{ id: "left-first" }, { id: "left-second" }],
    invitation: { teamId: "left-first,left-second" },
  };
  const right = {
    teams: [{ id: "right-first" }, { id: "right-second" }],
    invitation: { teamId: "right-first,right-second" },
  };
  expect(compareValues(left, right, context)).toEqual([]);

  for (const teamId of [
    "right-second,right-first",
    "right-first,unrelated",
    "right-first",
    "right-first,right-second,extra",
  ]) {
    expect(
      compareValues(left, { ...right, invitation: { teamId } }, context).length,
    ).toBeGreaterThan(0);
  }
});

test("dynamic role selectors retain their persisted role identity and literal role names", () => {
  const left = {
    persisted: { id: "left-role", role: "auditor" },
    url: "/organization/get-role?roleId=left-role",
  };
  const right = {
    persisted: { id: "right-role", role: "auditor" },
    url: "/organization/get-role?roleId=right-role",
  };
  expect(compareValues(left, right, context)).toEqual([]);
  expect(
    compareValues(left, { ...right, url: "/organization/get-role?roleId=unrelated" }, context)
      .length,
  ).toBeGreaterThan(0);
  expect(
    compareValues(left, { ...right, persisted: { ...right.persisted, role: "owner" } }, context)
      .length,
  ).toBeGreaterThan(0);
});

test("issued API-key entropy retains stored start, configured prefix, row scope and rotation", () => {
  const issued = (id: string, key: string, referenceId: string) => ({
    id,
    key,
    prefix: "test-",
    start: key.slice(0, 8),
    configId: "organization",
    referenceId,
    enabled: true,
    remaining: null,
  });
  const left = issued("left-id", "test-LeftFirstRandom", "left-org");
  const right = issued("right-id", "test-RightFirstRandm", "right-org");
  const read = ({ key: _key, ...row }: ReturnType<typeof issued>) => row;
  const a = {
    issued: left,
    read: read(left),
    next: issued("left-next", "test-LeftOtherRandom", "left-org"),
  };
  const b = {
    issued: right,
    read: read(right),
    next: issued("right-next", "test-RightOtherRandm", "right-org"),
  };
  expect(compareValues(a, b, context)).toEqual([]);

  for (const changed of [
    { ...b, read: { ...b.read, start: "test-Bad" } },
    { ...b, read: { ...b.read, start: b.read.start.slice(0, -1) } },
    { ...b, issued: { ...right, prefix: "other-" } },
    { ...b, read: { ...b.read, configId: "default" } },
    { ...b, read: { ...b.read, referenceId: "unrelated-org" } },
    { ...b, read: { ...b.read, id: "unrelated-row" } },
    { ...b, issued: { ...right, key: `${right.key}extra` } },
    { ...b, next: { ...b.next, key: right.key, start: right.start } },
    { ...b, read: { ...b.read, enabled: false } },
    { ...b, read: { ...b.read, remaining: 1 } },
  ]) {
    expect(compareValues(a, changed, context).length).toBeGreaterThan(0);
  }

  expect(compareValues({ key: "literal" }, { key: "changed" }, context).length).toBeGreaterThan(0);
  expect(
    compareValues({ issued: left, metadata: left }, { issued: right, metadata: left }, context),
  ).toEqual([]);
  expect(
    compareValues({ issued: left, metadata: left }, { issued: right, metadata: right }, context)
      .length,
  ).toBeGreaterThan(0);
  expect(
    compareValues(
      { issued: left, metadata: { nested: [left] } },
      { issued: right, metadata: { nested: [right] } },
      context,
    ).length,
  ).toBeGreaterThan(0);
});

for (const [name, left, right] of [
  ["provider", { providerId: "github" }, { providerId: "google" }],
  ["config", { configId: "one" }, { configId: "two" }],
  ["empty token", { token: "abc" }, { token: "" }],
  ["invalid timestamp", { expiresAt: "2026-10-01T00:00:00Z" }, { expiresAt: "invalid" }],
  ["wrong lifetime", { expiresAt: "2026-10-01T00:00:00Z" }, { expiresAt: "2026-10-02T00:00:00Z" }],
  ["missing expiry", { refreshTokenExpiresAt: null }, {}],
  ["error cause", { cause: "one" }, { cause: "two" }],
  [
    "wrong callback host",
    { callbackURL: "https://a.example/ok" },
    { callbackURL: "https://b.example/ok" },
  ],
  [
    "wrong callback protocol",
    { callbackURL: "http://localhost:3100/ok" },
    { callbackURL: "https://localhost:3200/ok" },
  ],
  ["wrong callback path", { callbackURL: "/ok" }, { callbackURL: "/wrong" }],
  ["array length", [1], [1, 2]],
  ["later array item", [1, { ok: true }], [1, { ok: false }]],
  ["null vs object", { user: null }, { user: {} }],
] as const) {
  test(`comparison rejects ${name}`, () =>
    expect(compareValues(left, right, context).length).toBeGreaterThan(0));
}

test("only configured server origins and opaque URL parameters are normalized", () => {
  expect(
    compareValues(
      { url: "http://localhost:3100/callback?state=abc&provider=github" },
      { url: "http://localhost:3200/callback?state=xyz&provider=github" },
      context,
    ),
  ).toEqual([]);
  expect(
    compareValues(
      { url: "http://localhost:3100/callback?state=abc" },
      { url: "http://elsewhere:3200/callback?state=xyz" },
      context,
    ).length,
  ).toBeGreaterThan(0);

  for (const changed of [
    "https://user@app.example/callback",
    "https://user:secret@app.example/callback",
  ]) {
    expect(
      compareValues(
        { callbackURL: "https://app.example/callback" },
        { callbackURL: changed },
        context,
      ),
    ).toContainEqual({ path: "callbackURL.username", reason: "value or type differs" });
  }

  expect(
    compareValues(
      { callbackURL: "https://user:first@app.example/callback" },
      { callbackURL: "https://user:second@app.example/callback" },
      context,
    ),
  ).toContainEqual({ path: "callbackURL.password", reason: "value or type differs" });
});

test("snapshots retain fields and array shapes include every item", () => {
  expect(normalizeClientValue({ token: "secret", cause: 1, refreshTokenExpiresAt: null })).toEqual({
    token: "secret",
    cause: 1,
    refreshTokenExpiresAt: null,
  });
  expect(jsonShape([{ ok: true }, { wrong: 1 }])).toEqual([{ ok: "boolean" }, { wrong: "number" }]);
});

test("API key response shapes stay literal while actual key relationships remain checked", () => {
  const issued = {
    key: "prefix-one",
    prefix: "prefix-",
    start: "prefix",
    configId: "default",
    enabled: true,
    remaining: null,
  };
  const other = { ...issued, key: "prefix-two" };
  const leftShape = {
    traces: [{ responseBodyShape: jsonShape({ ...issued, prefix: null, start: null }) }],
  };
  const rightShape = {
    traces: [{ responseBodyShape: jsonShape({ ...other, prefix: null, start: null }) }],
  };
  expect(compareValues(leftShape, rightShape, context)).toEqual([]);
  expect(
    compareValues(
      leftShape,
      {
        traces: [
          { responseBodyShape: jsonShape({ ...other, prefix: null, start: null, remaining: 1 }) },
        ],
      },
      context,
    ).length,
  ).toBeGreaterThan(0);
  expect(
    compareValues(
      leftShape,
      {
        traces: [
          {
            responseBodyShape: jsonShape({
              ...other,
              prefix: null,
              start: null,
              configId: undefined,
            }),
          },
        ],
      },
      context,
    ).length,
  ).toBeGreaterThan(0);
  // An identically named application property is not a trace type marker.
  expect(
    compareValues(
      { payload: { responseBodyShape: issued } },
      { payload: { responseBodyShape: other } },
      context,
    ),
  ).toEqual([]);
  expect(
    compareValues(
      { payload: { responseBodyShape: issued } },
      { payload: { responseBodyShape: { ...other, prefix: "unrelated" } } },
      context,
    ).length,
  ).toBeGreaterThan(0);
});

test("one-time-token storage preserves exact derivation session ownership and response header relationships", () => {
  const timestamp = "2026-09-30T00:00:00.000Z";
  const stored = (token: string, hashed: boolean) =>
    `one-time-token:${hashed ? createHash("sha256").update(token).digest("base64url") : token}`;

  for (const hashed of [false, true]) {
    const run = (side: string) => ({
      issued: { token: `${side}-ott` },
      owner: { id: `${side}-owner`, token: `${side}-session`, expiresAt: timestamp },
      other: { id: `${side}-other`, token: `${side}-other-session`, expiresAt: timestamp },
      persisted: {
        id: `${side}-proof`,
        identifier: stored(`${side}-ott`, hashed),
        value: `${side}-session`,
        expiresAt: timestamp,
        createdAt: timestamp,
        updatedAt: timestamp,
      },
      traces: [{ responseHeaders: { "set-ott": `${side}-ott` } }],
      url: `/__test/verification-state?identifier=${encodeURIComponent(stored(`${side}-ott`, hashed))}`,
    });
    const left = run("left");
    const right = run("right");
    expect(compareValues(left, right, context)).toEqual([]);

    for (const incorrect of [
      { ...right, persisted: { ...right.persisted, identifier: stored("unrelated", hashed) } },
      { ...right, persisted: { ...right.persisted, identifier: stored("right-ott", !hashed) } },
      { ...right, persisted: { ...right.persisted, identifier: "wrong-prefix:right-ott" } },
      { ...right, persisted: { ...right.persisted, value: "right-other-session" } },
      { ...right, persisted: { ...right.persisted, value: "unobserved-session" } },
      { ...right, persisted: { ...right.persisted, value: null } },
      { ...right, traces: [{ responseHeaders: { "set-ott": "rotated-ott" } }] },
      {
        ...right,
        url: `/__test/verification-state?identifier=${encodeURIComponent(stored("unrelated", hashed))}`,
      },
      { ...right, persisted: { ...right.persisted, expiresAt: "2026-09-30T00:03:00.000Z" } },
    ]) {
      expect(compareValues(left, incorrect, context).length).toBeGreaterThan(0);
    }
  }

  expect(
    compareValues(
      { identifier: "literal", value: "literal" },
      { identifier: "literal", value: "changed" },
      context,
    ).length,
  ).toBeGreaterThan(0);
});

test("JWTs and JWKS retain full claims key relationships rotation and key sizes", () => {
  const start = Date.parse("2026-09-30T00:00:00.000Z");
  const clocks = { ...context, leftStartedAt: start, rightStartedAt: start + 10000 };
  const encode = (header: unknown, payload: unknown, signature = "signature") =>
    [
      Buffer.from(JSON.stringify(header)).toString("base64url"),
      Buffer.from(JSON.stringify(payload)).toString("base64url"),
      Buffer.from(signature).toString("base64url"),
    ].join(".");
  const leftPayload = {
    sub: "alice",
    iat: start / 1000,
    exp: start / 1000 + 900,
    iss: context.leftBaseURL,
    aud: context.leftBaseURL,
    name: "Alice",
  };
  const rightPayload = {
    ...leftPayload,
    sub: "bob",
    iat: start / 1000 + 10,
    exp: start / 1000 + 910,
    iss: context.rightBaseURL,
    aud: context.rightBaseURL,
  };
  const leftHeader = { alg: "EdDSA", kid: "left-key" };
  const rightHeader = { alg: "EdDSA", kid: "right-key" };
  const leftKey = {
    kty: "OKP",
    alg: "EdDSA",
    crv: "Ed25519",
    kid: "left-key",
    x: Buffer.alloc(32, 1).toString("base64url"),
  };
  const rightKey = { ...leftKey, kid: "right-key", x: Buffer.alloc(32, 2).toString("base64url") };
  const left = {
    user: { id: "alice" },
    jwks: { keys: [leftKey] },
    token: encode(leftHeader, leftPayload),
    checked: leftPayload,
  };
  const right = {
    user: { id: "bob" },
    jwks: { keys: [rightKey] },
    token: encode(rightHeader, rightPayload),
    checked: rightPayload,
  };
  expect(compareValues(left, right, clocks)).toEqual([]);

  for (const incorrect of [
    { ...right, token: encode({ ...rightHeader, kid: "unrelated" }, rightPayload) },
    { ...right, token: encode(rightHeader, { ...rightPayload, sub: "wrong-user" }) },
    { ...right, token: encode(rightHeader, { ...rightPayload, exp: rightPayload.exp + 1 }) },
    { ...right, token: encode(rightHeader, { ...rightPayload, iss: "untrusted" }) },
    { ...right, token: encode(rightHeader, { ...rightPayload, name: "Bob" }) },
    { ...right, token: encode({ ...rightHeader, typ: "JWT" }, rightPayload) },
    { ...right, token: encode(rightHeader, rightPayload, "short") },
    { ...right, jwks: { keys: [{ ...rightKey, x: Buffer.alloc(31, 2).toString("base64url") }] } },
    { ...right, jwks: { keys: [] } },
  ]) {
    expect(compareValues(left, incorrect, clocks).length).toBeGreaterThan(0);
  }

  expect(
    compareValues(
      { ...left, again: left.token },
      { ...right, again: encode(rightHeader, rightPayload, "different") },
      clocks,
    ).length,
  ).toBeGreaterThan(0);

  const literalLeft = encode(leftHeader, {
    sub: "service-one",
    exp: 4102444800,
    iss: "custom",
    aud: ["one", "two"],
  });
  const literalRight = encode(rightHeader, {
    sub: "service-two",
    exp: 4102444800,
    iss: "custom",
    aud: ["one", "two"],
  });
  expect(
    compareValues({ token: literalLeft }, { token: literalRight }, clocks).length,
  ).toBeGreaterThan(0);

  const fixed = { sub: "service", iat: 100, exp: 4102444800, iss: "custom", aud: "custom" };
  expect(
    compareValues(
      { token: encode(leftHeader, fixed) },
      { token: encode(rightHeader, { ...fixed, iat: 110, exp: 4102444810 }) },
      clocks,
    ).length,
  ).toBeGreaterThan(0);
  expect(compareValues({ kid: "literal" }, { kid: "changed" }, clocks).length).toBeGreaterThan(0);
});

test("external JWT empty key selectors remain literal without allowing empty identities", () => {
  const leftPair = generateKeyPairSync("rsa", { modulusLength: 2048 });
  const rightPair = generateKeyPairSync("rsa", { modulusLength: 2048 });
  const claims = {
    sub: "external-owner",
    iat: 100,
    exp: 4102444800,
    iss: "https://accounts.google.com",
    aud: "local-client",
  };
  const encode = (pair: typeof leftPair, header: unknown, payload = claims) => {
    const input = [
      Buffer.from(JSON.stringify(header)).toString("base64url"),
      Buffer.from(JSON.stringify(payload)).toString("base64url"),
    ].join(".");
    return `${input}.${sign("RSA-SHA256", Buffer.from(input), pair.privateKey).toString("base64url")}`;
  };
  const header = { alg: "RS256", kid: "" };
  const leftToken = encode(leftPair, header);
  const rightToken = encode(rightPair, header);
  const left = { accounts: [{ idToken: leftToken }], repeated: leftToken };
  const right = { accounts: [{ idToken: rightToken }], repeated: rightToken };
  expect(compareValues(left, right, context)).toEqual([]);

  for (const token of [
    encode(rightPair, { ...header, kid: "nonempty" }),
    encode(rightPair, { alg: "RS256" }),
    encode(rightPair, { ...header, alg: "PS256" }),
    encode(rightPair, header, { ...claims, sub: "wrong-owner" }),
    encode(rightPair, header, { ...claims, exp: claims.exp + 1 }),
  ]) {
    expect(
      compareValues(left, { accounts: [{ idToken: token }], repeated: token }, context).length,
    ).toBeGreaterThan(0);
  }

  const rotated = encode(rightPair, header, { ...claims, iat: claims.iat + 1 });
  expect(compareValues(left, { ...right, repeated: rotated }, context).length).toBeGreaterThan(0);

  for (const empty of [{ user: { id: "" } }, { session: { token: "" } }, { token: "" }]) {
    expect(compareValues(empty, empty, context).length).toBeGreaterThan(0);
  }

  const leftKey = { ...leftPair.publicKey.export({ format: "jwk" }), alg: "RS256", kid: "" };
  const rightKey = { ...rightPair.publicKey.export({ format: "jwk" }), alg: "RS256", kid: "" };
  expect(
    compareValues({ jwks: { keys: [leftKey] } }, { jwks: { keys: [rightKey] } }, context).length,
  ).toBeGreaterThan(0);
});

test("accepted compact JWT encodings retain decoded claims key sizes and token relationships", () => {
  const encode = (header: unknown, payload: unknown, signature: Buffer) =>
    [
      Buffer.from(JSON.stringify(header)).toString("base64url"),
      Buffer.from(JSON.stringify(payload)).toString("base64url"),
      signature.toString("base64url"),
    ].join(".");
  const claims = {
    sub: "service",
    iat: 100,
    exp: 4102444800,
    iss: "literal",
    aud: "literal",
    permission: "read",
  };
  const leftHeader = { alg: "EdDSA", kid: "left-key" };
  const rightHeader = { alg: "EdDSA", kid: "right-key" };
  const pad = (value: string) => value + "=".repeat((4 - (value.length % 4)) % 4);
  const encodeVariants = (token: string): string[] => {
    const parts = token.split(".");

    if (!parts[0] || !parts[1] || !parts[2]) {
      throw new Error("three JWT segments are required");
    }

    const [header, payload, signature] = parts;
    const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    const lastIndex = alphabet.indexOf(signature.at(-1) ?? "");
    return [
      `${header}.${payload}.${pad(signature)}`,
      `${pad(header)}.${payload}.${signature}`,
      `${header}.${pad(payload)}.${signature}`,
      `${header}.${payload}.${signature.slice(0, -1)}${alphabet[lastIndex + 1]}`,
      `${header}.${payload}.${signature.slice(0, 20)} \t\n\r\f${signature.slice(20)}== `,
      `${header}.${payload.slice(0, 3)} \t\n\r\f${payload.slice(3)}.${signature}`,
    ];
  };
  const leftToken = encode(leftHeader, claims, Buffer.alloc(64, 1));
  const rightToken = encode(rightHeader, claims, Buffer.alloc(64, 2));
  const left = {
    key: {
      kid: "left-key",
      alg: "EdDSA",
      kty: "OKP",
      x: Buffer.alloc(32, 1).toString("base64url"),
    },
    token: leftToken,
  };
  const right = {
    key: { ...left.key, kid: "right-key", x: Buffer.alloc(32, 2).toString("base64url") },
    token: rightToken,
  };

  for (let index = 0; index < encodeVariants(leftToken).length; index++) {
    const a = { ...left, token: encodeVariants(leftToken)[index] };
    const b = { ...right, token: encodeVariants(rightToken)[index] };
    expect(compareValues(a, b, context)).toEqual([]);

    for (const wrongToken of [
      encode({ ...rightHeader, kid: "unrelated" }, claims, Buffer.alloc(64, 2)),
      encode({ ...rightHeader, typ: "JWT" }, claims, Buffer.alloc(64, 2)),
      encode(rightHeader, { ...claims, permission: "write" }, Buffer.alloc(64, 2)),
      encode(rightHeader, { ...claims, exp: claims.exp + 1 }, Buffer.alloc(64, 2)),
    ]) {
      const wrong = encodeVariants(wrongToken)[index];
      expect(compareValues(a, { ...b, token: wrong }, context).length).toBeGreaterThan(0);
    }

    const changedSignature = encodeVariants(encode(rightHeader, claims, Buffer.alloc(64, 3)))[
      index
    ];
    expect(
      compareValues({ ...a, again: a.token }, { ...b, again: changedSignature }, context).length,
    ).toBeGreaterThan(0);

    const shorter = encode(rightHeader, claims, Buffer.alloc(32, 2));
    expect(compareValues(a, { ...b, token: shorter + "=" }, context).length).toBeGreaterThan(0);
  }
});

test("nested OKP and EC shaped application claims stay literal alongside real public JWKS", () => {
  const leftPair = generateKeyPairSync("ed25519");
  const rightPair = generateKeyPairSync("ed25519");
  const leftKey = {
    ...leftPair.publicKey.export({ format: "jwk" }),
    alg: "EdDSA",
    kid: "left-key",
  };
  const rightKey = {
    ...rightPair.publicKey.export({ format: "jwk" }),
    alg: "EdDSA",
    kid: "right-key",
  };
  const encode = (pair: typeof leftPair, kid: string, metadata: unknown) => {
    const input = [
      Buffer.from(JSON.stringify({ alg: "EdDSA", kid })).toString("base64url"),
      Buffer.from(
        JSON.stringify({
          sub: "service",
          iat: 100,
          exp: 4102444800,
          iss: "fixed",
          aud: "fixed",
          metadata,
        }),
      ).toString("base64url"),
    ].join(".");
    return `${input}.${sign(null, Buffer.from(input), pair.privateKey).toString("base64url")}`;
  };

  for (const metadata of [
    { kty: "OKP", crv: "Ed25519", x: Buffer.alloc(32, 9).toString("base64url") },
    {
      kty: "EC",
      crv: "P-256",
      x: Buffer.alloc(32, 9).toString("base64url"),
      y: Buffer.alloc(32, 10).toString("base64url"),
    },
    { alg: "EdDSA", kid: "application-key-label" },
  ]) {
    const left = {
      jwks: { keys: [leftKey] },
      token: encode(leftPair, leftKey.kid, { nested: [metadata] }),
    };
    const right = {
      jwks: { keys: [rightKey] },
      token: encode(rightPair, rightKey.kid, { nested: [metadata] }),
    };
    expect(compareValues(left, right, context)).toEqual([]);

    const wrong =
      "x" in metadata
        ? { ...metadata, x: Buffer.alloc(32, 11).toString("base64url") }
        : { ...metadata, kid: "wrong-application-label" };
    expect(
      compareValues(
        left,
        { ...right, token: encode(rightPair, rightKey.kid, { nested: [wrong] }) },
        context,
      ).length,
    ).toBeGreaterThan(0);
    expect(
      compareValues(
        left,
        { ...right, token: encode(rightPair, "unrelated-key", { nested: [metadata] }) },
        context,
      ).length,
    ).toBeGreaterThan(0);
  }
});

test("scoped trace timestamp shapes remain literal while payloads cookies and arrays stay strict", () => {
  const trace = {
    actor: "owner",
    method: "GET",
    path: "/api/auth/get-session",
    responseStatus: 200,
    requestBodyShape: null,
    responseHeaders: { "content-type": "application/json" },
    responseCookies: {
      "session;/;/": { httpOnly: true, secure: false, maxAge: 604800, expiresAt: null },
    },
    responseBodyShape: {
      user: { id: "string", createdAt: "string", updatedAt: "string", banExpires: "null" },
      items: [{ id: "string" }, { id: "string" }],
    },
  };
  const left = { observation: { createdAt: "1970-01-01T00:00:00.000Z" }, traces: [trace] };
  expect(compareValues(left, structuredClone(left), context)).toEqual([]);
  expect(
    compareValues(left, { ...left, observation: { createdAt: "string" } }, context).length,
  ).toBeGreaterThan(0);
  expect(
    compareValues(
      left,
      {
        ...left,
        traces: [
          {
            ...trace,
            responseBodyShape: {
              ...trace.responseBodyShape,
              user: { ...trace.responseBodyShape.user, createdAt: "number" },
            },
          },
        ],
      },
      context,
    ).length,
  ).toBeGreaterThan(0);
  expect(
    compareValues(
      left,
      {
        ...left,
        traces: [
          {
            ...trace,
            responseBodyShape: {
              ...trace.responseBodyShape,
              user: { ...trace.responseBodyShape.user, extra: "string" },
            },
          },
        ],
      },
      context,
    ).length,
  ).toBeGreaterThan(0);
  expect(
    compareValues(
      left,
      {
        ...left,
        traces: [
          {
            ...trace,
            responseBodyShape: { ...trace.responseBodyShape, items: [{ id: "string" }] },
          },
        ],
      },
      context,
    ).length,
  ).toBeGreaterThan(0);
});

test("one comparison graph links observed issuance and transport owner token references", () => {
  const left = {
    observation: { id: "left-owner", token: "left-token" },
    traces: [{ responseHeaders: { location: "/reset-password/left-token?userId=left-owner" } }],
  };
  const right = {
    observation: { id: "right-owner", token: "right-token" },
    traces: [{ responseHeaders: { location: "/reset-password/right-token?userId=right-owner" } }],
  };
  expect(compareValues(left, right, context)).toEqual([]);
  expect(
    compareValues(
      left,
      {
        ...right,
        traces: [
          { responseHeaders: { location: "/reset-password/other-token?userId=right-owner" } },
        ],
      },
      context,
    ).length,
  ).toBeGreaterThan(0);
  expect(
    compareValues(
      left,
      {
        ...right,
        traces: [
          { responseHeaders: { location: "/reset-password/right-token?userId=other-owner" } },
        ],
      },
      context,
    ).length,
  ).toBeGreaterThan(0);
  expect(
    compareValues(
      { ...left, repeated: left.traces[0] },
      { ...right, repeated: right.traces[0] },
      context,
    ),
  ).toEqual([]);
  expect(
    compareValues(
      { ...left, repeated: left.traces[0] },
      {
        ...right,
        repeated: {
          responseHeaders: { location: "/reset-password/rotated-token?userId=right-owner" },
        },
      },
      context,
    ).length,
  ).toBeGreaterThan(0);
});

test("persisted device-code aliases preserve issued-code relationships and rotation", () => {
  for (const field of ["deviceCode", "userCode", "id", "token", "state"]) {
    const leftClaim = {
      exp: 4102444800,
      iss: "https://issuer.fixture",
      aud: "https://audience.fixture",
      custom: { [field]: "literal-left" },
    };
    const rightClaim = { ...leftClaim, custom: { [field]: "literal-right" } };
    expect(
      compareValues({ payload: leftClaim }, { payload: rightClaim }, context).some(
        (difference) => difference.path === `payload.custom.${field}`,
      ),
    ).toBe(true);
  }

  const left = {
    issued: { device_code: "device-a", user_code: "user-a" },
    persisted: { deviceCode: "device-a", userCode: "user-a" },
    rotated: { device_code: "device-b" },
  };
  const right = {
    issued: { device_code: "device-c", user_code: "user-c" },
    persisted: { deviceCode: "device-c", userCode: "user-c" },
    rotated: { device_code: "device-d" },
  };
  expect(compareValues(left, right, context)).toEqual([]);
  expect(
    compareValues(
      left,
      { ...right, persisted: { ...right.persisted, deviceCode: "wrong" } },
      context,
    ).length,
  ).toBeGreaterThan(0);
  expect(
    compareValues(left, { ...right, persisted: { ...right.persisted, userCode: "wrong" } }, context)
      .length,
  ).toBeGreaterThan(0);
  expect(
    compareValues(left, { ...right, rotated: { device_code: "device-c" } }, context).length,
  ).toBeGreaterThan(0);
});

test("empty custom device codes compare literally while other empty identities remain invalid", () => {
  for (const field of ["device_code", "user_code", "deviceCode", "userCode"]) {
    for (const value of ["", " "]) {
      expect(compareValues({ [field]: value }, { [field]: value }, context)).toEqual([]);
      for (const replacement of ["different-code", value === "" ? " " : ""]) {
        for (const [left, right] of [
          [value, replacement],
          [replacement, value],
        ]) {
          expect(
            compareValues({ [field]: left }, { [field]: right }, context).some(
              (difference) =>
                difference.path === field &&
                difference.reason === "literal empty device code differs",
            ),
          ).toBe(true);
        }
      }
    }
  }
  for (const field of ["id", "userId", "token", "access_token", "state"]) {
    expect(
      compareValues({ [field]: "" }, { [field]: "" }, context).some(
        (difference) =>
          difference.path === field && difference.reason === "empty identity or token",
      ),
    ).toBe(true);
  }
});

test("empty custom OAuth client IDs compare literally without relaxing credential identities", () => {
  for (const field of ["client_id", "clientId"]) {
    for (const value of ["", " "]) {
      expect(compareValues({ [field]: value }, { [field]: value }, context)).toEqual([]);
      for (const replacement of ["different-client", value === "" ? " " : ""]) {
        for (const [left, right] of [
          [value, replacement],
          [replacement, value],
        ]) {
          expect(
            compareValues({ [field]: left }, { [field]: right }, context).some(
              (diff) =>
                diff.path === field && diff.reason === "literal empty OAuth client ID differs",
            ),
          ).toBe(true);
        }
      }
    }
  }
  for (const field of ["id", "userId", "token", "client_secret", "access_token", "state"]) {
    expect(
      compareValues({ [field]: "" }, { [field]: "" }, context).some(
        (diff) => diff.reason === "empty identity or token",
      ),
    ).toBe(true);
  }
});

test("computed device session TTL permits only the proved floor boundary", () => {
  const start = Date.parse("2026-09-30T00:00:00.000Z");
  const clocks = {
    ...context,
    leftStartedAt: start,
    rightStartedAt: start + 10000,
    leftFinishedAt: start + 1300,
    rightFinishedAt: start + 11300,
  };
  const left = {
    persisted: {
      id: "left-id",
      userId: "left-owner",
      token: "left",
      expiresAt: new Date(start + 604800000).toISOString(),
    },
    issued: { access_token: "left", token_type: "Bearer", expires_in: 604800 },
  };
  const right = {
    persisted: {
      id: "right-id",
      userId: "right-owner",
      token: "right",
      expiresAt: new Date(start + 10000 + 604800000).toISOString(),
    },
    issued: { access_token: "right", token_type: "Bearer", expires_in: 604799 },
  };
  expect(compareValues(left, right, clocks)).toEqual([]);

  for (const incorrect of [
    { ...right, issued: { ...right.issued, expires_in: 604798 } },
    { ...right, issued: { ...right.issued, access_token: "unrelated" } },
    {
      ...right,
      persisted: {
        ...right.persisted,
        expiresAt: new Date(start + 10000 + 604700000).toISOString(),
      },
    },
    { ...right, issued: { ...right.issued, expires_in: 604801 } },
  ]) {
    expect(compareValues(left, incorrect, clocks).length).toBeGreaterThan(0);
  }

  expect(compareValues({ expires_in: 10 }, { expires_in: 9 }, clocks).length).toBeGreaterThan(0);
  expect(compareValues(left, right, context).length).toBeGreaterThan(0);

  for (const field of ["metadata", "additionalFields"]) {
    const differences = compareValues(
      { ...left, [field]: left.issued },
      { ...right, [field]: right.issued },
      clocks,
    );
    expect(differences.some((difference) => difference.path === `${field}.expires_in`)).toBe(true);
  }

  const shapeDiffs = compareValues(
    { ...left, traces: [{ responseBodyShape: left.issued }] },
    { ...right, traces: [{ responseBodyShape: right.issued }] },
    clocks,
  );
  expect(
    shapeDiffs.some((difference) => difference.path === "traces.0.responseBodyShape.expires_in"),
  ).toBe(true);

  const unproved = compareValues(
    { metadata: left.persisted, issued: left.issued },
    { metadata: right.persisted, issued: right.issued },
    clocks,
  );
  expect(unproved.some((difference) => difference.path === "issued.expires_in")).toBe(true);
});

test("actual custom API-key generators preserve observational prefix relationships", async () => {
  async function issue(baseURL: string, prefixed: boolean) {
    const startedAt = Date.now();
    const database = createDatabase(":memory:");
    const secret = prefixed ? "raw_abcdefghijklmnop" : "😀abcdefghijklmnop";
    const options = {
      baseURL,
      secret: "generator-harness-application-secret32",
      database,
      emailAndPassword: { enabled: true },
      rateLimit: { enabled: false },
      plugins: [
        apiKey({
          defaultPrefix: "raw_",
          startingCharactersConfig: { charactersLength: 2 },
          rateLimit: { enabled: false },
          customKeyGenerator: async () => secret,
        }),
      ],
    };
    await (await getMigrations(options)).runMigrations();
    const auth = betterAuth(options);
    const owner = await auth.api.signUpEmail({
      body: { email: "generator@harness.local", name: "Owner", password: "password123" },
    });
    const issued = await auth.api.createApiKey({
      body: { userId: owner.user.id, name: "application" },
    });
    // The actual creation response is backed by its real persisted SQLite row.
    const stored = database
      .prepare('SELECT "referenceId", prefix, start FROM apikey WHERE id = ?')
      .get(issued.id) as { referenceId: string; prefix: string; start: string };
    expect(stored).toEqual({
      referenceId: owner.user.id,
      prefix: "raw_",
      start: secret.substring(0, 2),
    });
    expect(issued.key).toBe(secret);
    expect(issued.prefix).toBe("raw_");
    expect(issued.start).toBe(secret.substring(0, 2));

    database.close();
    return { issued, startedAt, finishedAt: Date.now() };
  }

  const left = await issue(context.leftBaseURL, false);
  const right = await issue(context.rightBaseURL, false);
  const clocks = {
    ...context,
    leftStartedAt: left.startedAt,
    leftFinishedAt: left.finishedAt,
    rightStartedAt: right.startedAt,
    rightFinishedAt: right.finishedAt,
  };
  expect(compareValues(left.issued, right.issued, clocks)).toEqual([]);

  const prefixedLeft = await issue(context.leftBaseURL, true);
  const prefixedRight = await issue(context.rightBaseURL, true);
  const prefixClocks = {
    ...context,
    leftStartedAt: prefixedLeft.startedAt,
    leftFinishedAt: prefixedLeft.finishedAt,
    rightStartedAt: prefixedRight.startedAt,
    rightFinishedAt: prefixedRight.finishedAt,
  };
  expect(compareValues(prefixedLeft.issued, prefixedRight.issued, prefixClocks)).toEqual([]);

  const missingPrefix = { ...prefixedRight.issued, key: "bad_abcdefghijklmnop", start: "ba" };
  expect(compareValues(prefixedLeft.issued, missingPrefix, prefixClocks)).toContainEqual({
    path: "key",
    reason: "API key prefix relationship differs",
  });

  const wrongPrefix = { ...right.issued, prefix: "other_" };
  expect(compareValues(left.issued, wrongPrefix, clocks)).toContainEqual({
    path: "prefix",
    reason: "value or type differs",
  });
  expect(
    compareValues(left.issued, { ...right.issued, key: "raw_abcdefghijklmn", start: "ra" }, clocks),
  ).toContainEqual({ path: "key", reason: "API key prefix relationship differs" });
  expect(compareValues(left.issued, { ...right.issued, start: "xx" }, clocks)).toContainEqual({
    path: "start",
    reason: "API key stored-prefix relationship differs",
  });
});

test("published encrypted account cookies retain complete claims, clocks, identity and rotation", async () => {
  const secret = "local-harness-encryption-secret-32-bytes";
  const salt = "better-auth-account";
  const startedAt = Date.now();
  const account = {
    id: "account",
    userId: "owner",
    accountId: "provider-subject",
    providerId: "google",
    accessToken: "literal-access-token",
    refreshToken: null,
    scope: "openid email",
    password: null,
    permissions: ["read", "write"],
    details: { jti: "application-value", exp: 42 },
  };
  const issue = async (lifetime = 300) => {
    const token = await symmetricEncodeJWT(account, secret, salt, lifetime);
    const payload = await symmetricDecodeJWT(token, secret, salt);
    expect(payload).not.toBeNull();

    return { token, header: decodeProtectedHeader(token), payload: payload! };
  };
  const left = await issue();
  const right = await issue();
  const leftNext = await issue();
  const rightNext = await issue();
  expect(left.payload.jti).not.toBe(right.payload.jti);
  expect(left.token).not.toBe(right.token);

  const execution = {
    ...context,
    leftStartedAt: startedAt,
    rightStartedAt: startedAt,
    leftFinishedAt: Date.now(),
    rightFinishedAt: Date.now(),
  };
  const view = (first: typeof left, next: typeof left) => ({
    owner: { id: "owner" },
    account: { id: "account", userId: "owner" },
    first: { accountCookie: first },
    repeated: { accountCookie: first },
    next: { accountCookie: next },
  });
  const a = view(left, leftNext);
  const b = view(right, rightNext);
  expect(compareValues(a, b, execution)).toEqual([]);

  const changedPayload = (payload: Record<string, unknown>) => ({
    ...b,
    first: { accountCookie: { ...right, payload } },
    repeated: { accountCookie: { ...right, payload } },
  });

  for (const changed of [
    changedPayload({ ...right.payload, userId: "foreign" }),
    changedPayload({ ...right.payload, providerId: "github" }),
    changedPayload({ ...right.payload, refreshToken: "unexpected" }),
    changedPayload({ ...right.payload, permissions: ["read"] }),
    changedPayload({ ...right.payload, details: { jti: "changed-application-value", exp: 42 } }),
    changedPayload({ ...right.payload, exp: Number(right.payload.exp) + 1 }),
    changedPayload({
      ...right.payload,
      iat: Number(right.payload.iat) - 20,
      exp: Number(right.payload.exp) - 20,
    }),
    changedPayload({ ...right.payload, jti: "literal-not-generated" }),
    {
      ...b,
      repeated: {
        accountCookie: { ...right, payload: { ...right.payload, jti: rightNext.payload.jti } },
      },
    },
    { ...b, next: { accountCookie: right } },
    {
      ...b,
      next: {
        accountCookie: { ...rightNext, payload: { ...rightNext.payload, jti: right.payload.jti } },
      },
    },
    { ...b, first: { accountCookie: { ...right, header: { ...right.header, kid: "wrong" } } } },
    { ...b, first: { accountCookie: { ...right, header: { ...right.header, enc: "A256GCM" } } } },
    {
      ...b,
      first: { accountCookie: { ...right, token: right.token.split(".").slice(0, 4).join(".") } },
    },
    changedPayload({ ...right.payload, password: undefined }),
  ]) {
    expect(compareValues(a, changed, execution).length).toBeGreaterThan(0);
  }

  const noNull = structuredClone(b);
  delete noNull.first.accountCookie.payload.refreshToken;
  delete noNull.repeated.accountCookie.payload.refreshToken;
  expect(compareValues(a, noNull, execution).length).toBeGreaterThan(0);

  // Actual source-readable protected extensions remain literal, even when their
  // names look like generated identities or token fields elsewhere in a trace.
  const key = new Uint8Array(
    hkdfSync("sha256", secret, salt, "BetterAuth.js Generated Encryption Key", 64),
  );
  const extended = async (extension: Record<string, string>) => {
    const token = await new EncryptJWT(account)
      .setProtectedHeader({ ...left.header, ...extension, alg: "dir", enc: "A256CBC-HS512" })
      .setIssuedAt()
      .setExpirationTime("5m")
      .setJti(crypto.randomUUID())
      .encrypt(key);
    const payload = await symmetricDecodeJWT(token, secret, salt);
    expect(payload).not.toBeNull();

    return { token, header: decodeProtectedHeader(token), payload: payload! };
  };

  for (const headerKey of ["id", "token", "issuerURL", "createdAt"]) {
    const first = await extended({
      [headerKey]:
        headerKey === "createdAt"
          ? new Date(startedAt).toISOString()
          : "http://localhost:3100/header",
    });
    const second = await extended({
      [headerKey]:
        headerKey === "createdAt"
          ? new Date(startedAt + 1).toISOString()
          : "http://localhost:3200/header",
    });
    const diff = compareValues(view(first, leftNext), view(second, rightNext), execution);
    expect(diff).toContainEqual({
      path: "first.accountCookie.header",
      reason: "protected encrypted cookie header differs",
    });
  }

  for (const [field, value] of [
    ["providerId", "github"],
    ["userId", "foreign"],
    ["exp", Number(right.payload.exp) + 1],
  ] as const) {
    const diff = compareValues(a, changedPayload({ ...right.payload, [field]: value }), execution);
    expect(
      diff.some(
        (item) =>
          item.path === `first.accountCookie.payload.${field}` ||
          (field === "exp" && item.reason === "JWT lifetime differs"),
      ),
    ).toBe(true);
    expect(
      diff.some((item) => item.reason === "the same encrypted cookie has different decoded claims"),
    ).toBe(false);
  }

  const differentLifetime = await issue(301);
  expect(compareValues(a, view(differentLifetime, rightNext), execution).length).toBeGreaterThan(0);
  // Claims outside the authenticated envelope retain literal application values.
  expect(
    compareValues({ payload: left.payload }, { payload: right.payload }, execution).length,
  ).toBeGreaterThan(0);
  expect(
    compareValues(
      { metadata: { accountCookie: left } },
      { metadata: { accountCookie: right } },
      execution,
    ).length,
  ).toBeGreaterThan(0);
  expect(
    compareValues(
      { additionalFields: { accountCookie: left } },
      { additionalFields: { accountCookie: right } },
      execution,
    ).length,
  ).toBeGreaterThan(0);
});

test("actual admin URLs preserve literal empty selectors without admitting empty generated identities", async () => {
  async function observe(baseURL: string, id: string) {
    const database = createDatabase(":memory:");
    const options = {
      baseURL,
      secret: "query-harness-application-secret32",
      database,
      plugins: [admin()],
      rateLimit: { enabled: false },
    };
    try {
      await (await getMigrations(options)).runMigrations();
      const auth = betterAuth(options);
      const url = new URL("/api/auth/admin/get-user", baseURL);
      url.searchParams.set("id", id);
      const response = await auth.handler(new Request(url));
      expect(response.status).toBe(401);
      expect(response.headers.get("content-type")).toBe("application/json");

      const body = await response.text();
      expect(body).toBe("");

      return { path: url.href, status: response.status, body };
    } finally {
      database.close();
    }
  }

  for (const id of ["", " "]) {
    const left = await observe(context.leftBaseURL, id);
    const right = await observe(context.rightBaseURL, id);
    expect(compareValues(left, right, context)).toEqual([]);

    for (const path of [
      right.path.replace("id=" + (id ? "+" : ""), "id=different"),
      right.path.replace("id=" + (id ? "+" : ""), ""),
      right.path + "&id=extra",
      right.path.replace("id=" + (id ? "+" : ""), "id=" + (id ? "" : "+")),
    ]) {
      expect(compareValues(left, { ...right, path }, context).length).toBeGreaterThan(0);
    }
  }

  for (const value of [
    { id: "" },
    { userId: " " },
    { token: "" },
    { path: { query: { id: [""] } } },
  ]) {
    expect(compareValues(value, structuredClone(value), context).length).toBeGreaterThan(0);
  }

  // A queried observed identity still participates in the same graph.
  const left = { user: { id: "owner-left" }, path: "/admin/get-user?id=owner-left" };
  const right = { user: { id: "owner-right" }, path: "/admin/get-user?id=owner-right" };
  expect(compareValues(left, right, context)).toEqual([]);
  expect(
    compareValues(left, { ...right, path: "/admin/get-user?id=foreign" }, context).length,
  ).toBeGreaterThan(0);
});

test("actual admin ID filter URLs retain observed user identities and every literal selector and operand", async () => {
  async function observe(baseURL: string) {
    const database = createDatabase(":memory:");
    const options = {
      baseURL,
      secret: "array-filter-harness-application-secret32",
      database,
      emailAndPassword: { enabled: true },
      plugins: [admin()],
      rateLimit: { enabled: false },
    };
    try {
      await (await getMigrations(options)).runMigrations();
      const auth = betterAuth(options);
      const users = [];

      for (const name of ["First", "Second"]) {
        const created = await auth.api.signUpEmail({
          body: { name, email: `${name.toLowerCase()}@example.test`, password: "password123" },
          headers: new Headers({ origin: baseURL }),
        });
        users.push(created.user);
      }

      let path = "";
      const client = createAuthClient({
        baseURL,
        plugins: [adminClient()],
        fetchOptions: {
          customFetchImpl: async (input, init) => {
            const request = new Request(input, init);
            path = request.url;
            return auth.handler(request);
          },
        },
      });
      const result = await client.admin.listUsers({
        query: {
          filterField: "id",
          filterOperator: "in",
          filterValue: [users[0]!.id, users[1]!.id, users[0]!.id],
        },
      });
      expect(result.error?.status).toBe(401);
      expect(new URL(path).searchParams.getAll("filterValue")).toEqual([
        users[0]!.id,
        users[1]!.id,
        users[0]!.id,
      ]);

      return { users, path, result };
    } finally {
      database.close();
    }
  }

  const left = await observe(context.leftBaseURL);
  const right = await observe(context.rightBaseURL);
  expect(compareValues(left, right, context)).toEqual([]);

  function changed(value: typeof right, mutate: (url: URL) => void) {
    const url = new URL(value.path);
    mutate(url);
    return { ...value, path: url.href };
  }
  const alias = (value: typeof right) =>
    changed(value, (url) => url.searchParams.set("filterField", "_id"));
  expect(compareValues(alias(left), alias(right), context)).toEqual([]);
  expect(compareValues(alias(left), right, context).length).toBeGreaterThan(0);

  for (const operands of [
    [right.users[1]!.id, right.users[0]!.id, right.users[0]!.id],
    [right.users[0]!.id, right.users[1]!.id],
    [right.users[0]!.id, right.users[1]!.id, "foreign"],
    [right.users[0]!.id, right.users[1]!.id, right.users[1]!.id],
  ]) {
    expect(
      compareValues(
        left,
        changed(right, (url) => {
          url.searchParams.delete("filterValue");
          for (const id of operands) {
            url.searchParams.append("filterValue", id);
          }
        }),
        context,
      ).length,
    ).toBeGreaterThan(0);
  }

  for (const mutate of [
    (url: URL) => url.searchParams.set("filterField", "email"),
    (url: URL) => url.searchParams.delete("filterField"),
    (url: URL) => url.searchParams.delete("filterOperator"),
    (url: URL) => url.searchParams.delete("filterValue"),
    (url: URL) => url.searchParams.append("filterField", "id"),
    (url: URL) => url.searchParams.set("filterOperator", "not_in"),
    (url: URL) => url.searchParams.set("filterValue", ""),
    (url: URL) => {
      url.hash = "changed";
    },
  ]) {
    expect(compareValues(left, changed(right, mutate), context).length).toBeGreaterThan(0);
  }

  // The same full observed ID strings are literal outside this known ID selector.
  for (const mutate of [
    (url: URL) => url.searchParams.set("filterField", "name"),
    (url: URL) => {
      url.hostname = "external.example.test";
      url.port = "";
    },
    (url: URL) => {
      url.pathname = "/application/list-users";
    },
  ]) {
    expect(
      compareValues(changed(left, mutate), changed(right, mutate), context).length,
    ).toBeGreaterThan(0);
  }

  expect(
    compareValues(
      { ...left, metadata: { filterValue: left.users[0]!.id } },
      { ...right, metadata: { filterValue: right.users[0]!.id } },
      context,
    ).length,
  ).toBeGreaterThan(0);
});

test("Source-coerced empty cached session userId compares literally without mapping empty identities", () => {
  const observation = { session: { userId: "", token: "signed-session" } };
  expect(compareValues(observation, observation, context)).toEqual([]);
  expect(
    compareValues(observation, { session: { userId: "foreign", token: "signed-session" } }, context)
      .length,
  ).toBeGreaterThan(0);
  expect(compareValues({ user: { id: "" } }, { user: { id: "" } }, context).length).toBeGreaterThan(
    0,
  );
});

test("revived year rollover accepts Source's six-digit ISO output while malformed years and changed lifetimes still fail", () => {
  const rollover = new Date("9999-12-31T24:00:00.000Z").toISOString();
  expect(rollover).toBe("+010000-01-01T00:00:00.000Z");
  const observation = { session: { expiresAt: rollover } };
  expect(compareValues(observation, observation, context)).toEqual([]);
  expect(
    compareValues(observation, { session: { expiresAt: "+010001-01-01T00:00:00.000Z" } }, context)
      .length,
  ).toBeGreaterThan(0);
  const malformed = { session: { expiresAt: "+10000-01-01T00:00:00.000Z" } };
  expect(compareValues(malformed, malformed, context).length).toBeGreaterThan(0);
});

// The issued state is independent evidence for nonce aliases inside JWT claims.
test("OIDC nonce aliases retain URL state and JWT equality and presence", () => {
  const encode = (nonce?: string) =>
    [
      Buffer.from(JSON.stringify({ alg: "RS256" })).toString("base64url"),
      Buffer.from(
        JSON.stringify({
          iss: "https://issuer.example.invalid",
          aud: "client",
          exp: 4102444800,
          nonce,
        }),
      ).toString("base64url"),
      Buffer.from("signature").toString("base64url"),
    ].join(".");
  const observation = (nonce: string) => ({
    url: `https://issuer.example.invalid/authorize?nonce=${nonce}`,
    stateBinding: { idTokenNonce: nonce },
    idToken: encode(nonce),
  });
  const left = observation("left-issued");
  const right = observation("right-issued");
  expect(compareValues(left, right, context)).toEqual([]);
  for (const changed of [
    { ...right, url: "https://issuer.example.invalid/authorize" },
    { ...right, url: "https://issuer.example.invalid/authorize?nonce=other-issued" },
    { ...right, stateBinding: {} },
    { ...right, stateBinding: { idTokenNonce: "other-issued" } },
    { ...right, idToken: encode("other-issued") },
    { ...right, idToken: encode() },
  ]) {
    expect(compareValues(left, changed, context).length).toBeGreaterThan(0);
  }
});

test("SCIM generated locations retain their resource identity and bounded metadata clocks", () => {
  const started = Date.parse("2026-10-14T10:00:00.000Z");
  const make = (base: string, id: string, offset: number) => ({
    traces: [
      {
        responseBody: {
          schemas: ["urn:ietf:params:scim:schemas:core:2.0:Group"],
          id,
          meta: {
            created: new Date(started + offset).toISOString(),
            lastModified: new Date(started + offset).toISOString(),
            location: `${base}/api/auth/scim/v2/Groups/${id}`,
          },
        },
        responseHeaders: {
          location: `${base}/api/auth/scim/v2/Groups/${id}`,
          "content-location": `${base}/api/auth/scim/v2/Groups/${id}`,
        },
      },
    ],
  });
  const left = make(context.leftBaseURL, "left-group", 5);
  const right = make(context.rightBaseURL, "right-group", 10);
  const clock = { ...context, leftStartedAt: started, rightStartedAt: started };
  expect(compareValues(left, right, clock)).toEqual([]);
  const wrongLink = structuredClone(right);
  wrongLink.traces[0]!.responseHeaders["content-location"] =
    `${context.rightBaseURL}/api/auth/scim/v2/Groups/other-group`;
  expect(compareValues(left, wrongLink, clock).length).toBeGreaterThan(0);
  const wrongType = structuredClone(right);
  wrongType.traces[0]!.responseHeaders.location = `${context.rightBaseURL}/api/auth/scim/v2/Users/right-group`;
  expect(compareValues(left, wrongType, clock).length).toBeGreaterThan(0);
  const wrongTime = make(context.rightBaseURL, "right-group", 60000);
  expect(compareValues(left, wrongTime, clock).length).toBeGreaterThan(0);
  const invalid = structuredClone(right);
  invalid.traces[0]!.responseBody.meta.created = "yesterday";
  expect(compareValues(left, invalid, clock).length).toBeGreaterThan(0);
});

test("popup SDK token headers require signed issuance and a subsequent owned session read", () => {
  const secret = "popup-header-comparator-fixture-secret";
  const sample = (token: string, owner: string) => {
    const signed = `${token}.${createHmac("sha256", secret).update(token).digest("base64")}`;
    const cookie = `better-auth.session_token=${encodeURIComponent(signed)}`;
    return {
      value: {
        traces: [
          {
            path: "/__test/oauth-popup/server-callback",
            responseStatus: 200,
            responseHeaders: { "set-auth-token": signed },
          },
          {
            path: "/__test/profiles/oauth-popup/api/auth/get-session",
            responseStatus: 200,
            responseBody: { user: { id: owner }, session: { userId: owner, token } },
          },
        ],
      },
      windows: [
        { startedAt: 0, finishedAt: 1, inputDates: {}, issuedSessionCookie: cookie },
        { startedAt: 2, finishedAt: 3, inputDates: {}, sessionCookie: cookie },
      ],
    };
  };
  const left = sample("left-token", "left-owner");
  const right = sample("right-token", "right-owner");
  const proof = {
    ...context,
    sessionCookieSecret: secret,
    leftRequestWindows: left.windows,
    rightRequestWindows: right.windows,
  };
  expect(compareValues(left.value, right.value, proof)).toEqual([]);
  for (const mutation of ["signature", "header", "owner", "read", "endpoint"] as const) {
    const invalid = structuredClone(right);
    if (mutation === "signature") invalid.windows[0]!.issuedSessionCookie += "tampered";
    if (mutation === "header") {
      invalid.value.traces[0]!.responseHeaders!["set-auth-token"] += "tampered";
    }
    if (mutation === "owner") {
      invalid.value.traces[1]!.responseBody!.session.userId = "foreign-owner";
    }
    if (mutation === "read") invalid.windows[1]!.sessionCookie = "";
    if (mutation === "endpoint") invalid.value.traces[0]!.path = "/unrelated";
    expect(
      compareValues(left.value, invalid.value, { ...proof, rightRequestWindows: invalid.windows })
        .length,
    ).toBeGreaterThan(0);
  }
});
