import { createHash, createHmac } from "node:crypto";

import { expect, test } from "vitest";

import { compareValues } from "../support/compare";
import type { TraceEntry } from "../support/trace";
import type { RequestWindow } from "../support/trace-window";

const secret = "compat-test-only-key-not-real-minimum-32chars";
const lifetime = 604_800_000;
const start = Date.UTC(2026, 11, 3);

function scenario(side: string, delay: number, defect?: string) {
  const traces: TraceEntry[] = [];
  const windows: RequestWindow[] = [];
  const users: object[] = [];
  const sessions: object[] = [];
  const accounts: object[] = [];
  const events: object[] = [];
  const observation = {};
  const date = (offset: number) => new Date(start + delay + offset).toISOString();
  const stamp = (offset: number) => ({ createdAt: date(offset), updatedAt: date(offset) });
  const signed = (token: string) => {
    const signature = createHmac("sha256", secret).update(token).digest("base64");
    return `better-auth.session_token=${encodeURIComponent(`${token}.${signature}`)}`;
  };
  function trace(
    actor: string,
    method: string,
    path: string,
    offset: number,
    responseStatus: number,
    responseBody?: unknown,
    details?: Partial<RequestWindow>,
  ) {
    traces.push({
      actor,
      method,
      path,
      responseStatus,
      responseBody,
      requestBodyShape: null,
      responseBodyShape: null,
      responseHeaders: {},
      responseCookies: {},
    });
    windows.push({
      startedAt: start + delay + offset,
      finishedAt: start + delay + offset + 10,
      inputDates: {},
      ...details,
    });
  }
  function state(offset: number) {
    const body = structuredClone({ users, sessions, accounts, events });
    trace("primary", "GET", "/__test/anonymous/state", offset, 200, undefined, {
      controlObservation: {
        kind: "anonymous",
        body,
        digest: createHash("sha256").update(JSON.stringify(body)).digest("hex"),
      },
    });
    return body;
  }
  for (const [mode, actor, label, offset] of [
    ["disabled", "disabled", "afterDisabled", 100],
    ["link-error", "errors", "afterError", 200],
  ] as const) {
    const path = `/__test/profiles/anonymous-${mode}/api/auth`;
    const oldUser = { id: `${side}-${mode}-old-user`, ...stamp(offset + 1) };
    const newUser = { id: `${side}-${mode}-new-user`, ...stamp(offset + 41) };
    const session = (userId: string, time: number, expiry = time + lifetime) => ({
      id: `${userId}-session`,
      userId,
      token: `${userId}-token`,
      ...stamp(time),
      expiresAt: date(expiry),
    });
    const oldSession = session(oldUser.id, offset + 2);
    const newSession = session(
      newUser.id,
      offset + 43,
      offset + 43 + lifetime + (defect === "expiry" ? 1000 : 0),
    );
    const accountTime = offset + (defect === "stale account" ? 20 : 42);
    const account = {
      id: `${newUser.id}-account`,
      userId: newUser.id,
      accountId: newUser.id,
      providerId: "credential",
      ...stamp(accountTime),
    };
    const oldCookie = signed(oldSession.token);
    trace(
      actor,
      "POST",
      `${path}/sign-in/anonymous`,
      offset,
      200,
      { user: oldUser, token: oldSession.token },
      { issuedSessionCookie: oldCookie },
    );
    sessions.push(oldSession);
    users.push(oldUser);
    state(offset + (defect === "overlap" ? 35 : 20));
    const response =
      mode === "disabled"
        ? { user: newUser, token: newSession.token }
        : { code: "APPLICATION_LINK_DENIED" };
    trace(
      actor,
      "POST",
      `${path}/sign-up/email`,
      offset + 40,
      mode === "disabled" ? 200 : 403,
      response,
      {
        sessionCookie: defect === "different owner" ? signed("foreign") : oldCookie,
        issuedSessionCookie: signed(newSession.token),
      },
    );
    sessions.push(newSession);
    users.push(newUser);
    accounts.push(account);
    events.push({
      mode,
      path: "/sign-up/email",
      anonymousUser: { user: oldUser, session: oldSession },
      newUser: {
        user: newUser,
        session:
          defect === "callback copy" ? { ...newSession, updatedAt: date(offset + 44) } : newSession,
      },
    });
    Object.assign(observation, { [label]: state(offset + 60) });
    trace(actor, "GET", `${path}/get-session`, offset + 80, 200, {
      user: newUser,
      session: newSession,
    });
  }
  return { traces, windows, observation };
}

test("anonymous cancellation uses only the signed writers of retained rows and link receipts", () => {
  const left = scenario("reference", 0);
  const verify = (delay: number, defect?: string, enabled = true) => {
    const right = scenario("candidate", delay, defect);
    return compareValues(
      { observation: left.observation, traces: left.traces },
      { observation: right.observation, traces: right.traces },
      {
        leftBaseURL: "http://localhost:3001",
        rightBaseURL: "http://localhost:3002",
        leftStartedAt: start,
        rightStartedAt: start + 10_000,
        leftRequestWindows: left.windows,
        rightRequestWindows: right.windows,
        sessionCookieSecret: secret,
        ...(enabled && { anonymousCancellationClock: true }),
      },
    );
  };
  expect(verify(13_000, undefined, false).map(({ path }) => path)).toContain(
    "observation.afterDisabled.accounts.0.createdAt",
  );
  expect(verify(13_000)).toEqual([]);
  for (const defect of ["stale account", "expiry", "callback copy", "different owner", "overlap"]) {
    expect(verify(10_000, defect), defect).toEqual(
      expect.arrayContaining([
        expect.objectContaining({ path: "observation.afterDisabled" }),
        expect.objectContaining({ path: "observation.afterError" }),
      ]),
    );
  }
});
