import { createHmac } from "node:crypto";

import { expect, test } from "vitest";

import { compareValues, type ComparisonContext } from "../support/compare";

test("Salesforce callback and refresh dates must fall in the owning request windows", () => {
  const secret = "test-only-salesforce-session-secret";
  const profile = "/__test/profiles/provider-batch-salesforce-family-sandbox/api/auth";
  const epoch = Date.parse("2026-01-01T00:00:00Z");
  const date = (offset: number) => new Date(epoch + offset).toISOString();
  const side = (name: string, callback: number) => {
    const user = {
      id: `${name}-user`,
      email: "sf@example.test",
      createdAt: date(callback + 5),
      updatedAt: date(callback + 5),
    };
    const token = `${name}-token`;
    const session = {
      id: `${name}-session`,
      token,
      userId: user.id,
      createdAt: date(callback + 5),
      updatedAt: date(callback + 5),
      expiresAt: date(callback + 5 + 604_800_000),
    };
    const signature = createHmac("sha256", secret).update(token).digest("base64");
    const cookie = `better-auth.session_token=${encodeURIComponent(`${token}.${signature}`)}`;
    const window = (start: number) => ({
      startedAt: epoch + start,
      finishedAt: epoch + start + 10,
      inputDates: {},
    });
    return {
      value: {
        observation: { user: { ...user }, session: { ...session } },
        traces: [
          {
            path: `${profile}/callback/salesforce?code=family-code`,
            method: "GET",
            responseStatus: 302,
          },
          {
            path: `${profile}/get-session`,
            method: "GET",
            responseStatus: 200,
            responseBody: { user, session },
          },
          {
            path: `${profile}/refresh-token`,
            method: "POST",
            responseStatus: 200,
            responseBody: {
              accessToken: "family-refreshed-access",
              accessTokenExpiresAt: date(callback + 45 + 3_600_000),
            },
          },
        ],
      },
      windows: [
        { ...window(callback), issuedSessionCookie: cookie },
        { ...window(callback + 20), sessionCookie: cookie },
        { ...window(callback + 40), sessionCookie: cookie },
      ],
    };
  };
  const left = side("left", 100);
  const right = side("right", 6_000);
  const context: ComparisonContext = {
    leftBaseURL: "http://localhost:3001",
    rightBaseURL: "http://localhost:3002",
    leftStartedAt: epoch,
    rightStartedAt: epoch,
    sessionCookieSecret: secret,
    leftRequestWindows: left.windows,
    rightRequestWindows: right.windows,
  };
  expect(compareValues(left.value, right.value, context)).toEqual([]);

  const shifted = structuredClone(right.value);
  shifted.traces[2]!.responseBody!.accessTokenExpiresAt = date(3_600_000 + 6_100);
  expect(compareValues(left.value, shifted, context).map(({ path }) => path)).toContain(
    "traces.2.responseBody.accessTokenExpiresAt",
  );
  const wrongCookie = "better-auth.session_token=invalid";
  const invalidRights = right.windows.map((window, index) =>
    index === 0
      ? { ...window, issuedSessionCookie: wrongCookie }
      : { ...window, sessionCookie: wrongCookie },
  );
  const differences = compareValues(left.value, right.value, {
    ...context,
    rightRequestWindows: invalidRights,
  }).map(({ path }) => path);
  expect(differences).toContain("observation.session.createdAt");
  expect(differences).toContain("traces.2.responseBody.accessTokenExpiresAt");
});
