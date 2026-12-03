import { createHash, createHmac } from "node:crypto";

import { expect, test } from "vitest";

import { compareValues } from "../support/compare";
import type { TraceEntry } from "../support/trace";
import type { RequestWindow } from "../support/trace-window";

const secret = "compat-test-only-key-not-real-minimum-32chars";
const start = Date.UTC(2026, 11, 3);

function lifecycle(port: number, offset: number, defect?: string) {
  const traces: TraceEntry[] = [];
  const windows: RequestWindow[] = [];
  const baseURL = `http://localhost:${port}`;
  const email = "fixture@example.test";
  const userId = `user-${port}`;
  const sessionToken = `session-${port}`;
  const organizationId = `organization-${port}`;
  const date = (delta: number) => new Date(start + offset + delta).toISOString();
  const issued = (start + offset) / 1000;
  const iat = defect === "stale JWT" ? issued - 1 : issued;
  const encode = (value: object) => Buffer.from(JSON.stringify(value)).toString("base64url");
  const message = [
    encode({ alg: "HS256" }),
    encode({
      email,
      userId: defect === "wrong token owner" ? "unrelated" : userId,
      iat,
      exp: iat + (defect === "different lifetime" ? 3500 : 3600),
      ...(defect === "extra claim" && { scope: "profile" }),
    }),
  ].join(".");
  const signature = createHmac("sha256", defect === "wrong signature" ? "another-key" : secret)
    .update(message)
    .digest("base64url");
  const token = `${message}.${signature}`;
  const consume = `/api/auth/verify-email?token=${token}`;
  const outbox = {
    token,
    url: `${defect === "wrong issuing origin" ? "http://localhost:3999" : baseURL}${consume}&callbackURL=%2F`,
  };
  const cookie = `better-auth.session_token=${encodeURIComponent(
    `${sessionToken}.${createHmac("sha256", secret).update(sessionToken).digest("base64")}`,
  )}`;
  function trace(
    method: string,
    path: string,
    delta: number,
    responseBody: unknown,
    details?: Partial<RequestWindow>,
  ) {
    traces.push({
      method,
      path,
      actor: "pinned-organization",
      requestBodyShape: null,
      responseStatus: 200,
      responseHeaders: {},
      responseCookies: {},
      responseBodyShape: null,
      responseBody,
    });
    windows.push({
      startedAt: start + offset + delta,
      finishedAt: start + offset + delta + 5,
      inputDates: {},
      ...details,
    });
  }
  trace(
    "POST",
    "/api/auth/send-verification-email",
    10,
    { status: true },
    { verificationInput: { email } },
  );
  trace(
    "GET",
    `/__test/verification-email?email=${encodeURIComponent(email)}`,
    defect === "overlap" ? 12 : 20,
    undefined,
    {
      controlObservation: {
        kind: "verification-email",
        body: outbox,
        digest:
          defect === "wrong receipt digest"
            ? "stale"
            : createHash("sha256").update(JSON.stringify(outbox)).digest("hex"),
      },
    },
  );
  trace("GET", consume, 30, { status: true, user: null });
  const user = {
    id: userId,
    email,
    emailVerified: true,
    updatedAt: date(defect === "stale user write" ? 18 : 32),
  };
  trace(
    "POST",
    "/api/auth/sign-in/email",
    40,
    { token: sessionToken, user },
    { issuedSessionCookie: cookie },
  );
  trace(
    "POST",
    "/api/auth/organization/set-active",
    60,
    { id: organizationId },
    {
      sessionCookie: cookie,
      verificationInput: { organizationId },
    },
  );
  trace(
    "GET",
    "/api/auth/get-session",
    70,
    {
      user,
      session: {
        id: sessionToken,
        userId,
        token: sessionToken,
        activeOrganizationId: organizationId,
        createdAt: date(42),
        expiresAt: date(604_800_042),
        updatedAt: date(defect === "stale session write" ? 49 : 62),
      },
    },
    { sessionCookie: cookie },
  );
  return { traces, windows, baseURL };
}

test("pinned organization JWTs and timestamps follow their actual paired requests", () => {
  const left = lifecycle(3001, 2000);
  const differences = (pacing: number, defect?: string, enabled = true) => {
    const right = lifecycle(3002, 10_000 + pacing, defect);
    return compareValues(
      { traces: left.traces },
      { traces: right.traces },
      {
        leftBaseURL: left.baseURL,
        rightBaseURL: right.baseURL,
        leftStartedAt: start,
        rightStartedAt: start + 8000,
        leftFinishedAt: start + 7000,
        rightFinishedAt: start + 15_000,
        leftRequestWindows: left.windows,
        rightRequestWindows: right.windows,
        sessionCookieSecret: secret,
        ...(enabled && { pinnedOrganizationLifecycleClock: true }),
      },
    ).map(({ path }) => path);
  };
  expect(differences(3000, undefined, false)).toEqual(
    expect.arrayContaining([
      "traces.2.path.query.token.0.payload.exp",
      "traces.3.responseBody.user.updatedAt",
      "traces.5.responseBody.session.updatedAt",
    ]),
  );
  expect(differences(3000)).toEqual([]);
  for (const defect of [
    "stale JWT",
    "wrong signature",
    "different lifetime",
    "wrong token owner",
    "extra claim",
    "wrong issuing origin",
    "wrong receipt digest",
    "overlap",
  ]) {
    expect(differences(0, defect), defect).toContain("traces.2.path.query.token.0");
  }
  expect(differences(0, "stale user write")).toContain("traces.3.responseBody.user.updatedAt");
  expect(differences(0, "stale session write")).toContain(
    "traces.5.responseBody.session.updatedAt",
  );
});
