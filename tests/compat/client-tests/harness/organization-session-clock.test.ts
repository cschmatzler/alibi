import { createHash, createHmac } from "node:crypto";
import { setTimeout } from "node:timers/promises";

import { createAuthClient } from "better-auth/client";
import { expect, test } from "vitest";

import { startFixture } from "../support/assurance/processes";
import {
  compareValues,
  type ComparisonContext,
  type PhysicalObservation,
} from "../support/compare";
import { readUserState } from "../support/controls";
import { normalizeClientValue } from "../support/normalize";
import { createTracingFetch, requestWindow, type TraceEntry } from "../support/trace";
import type { RequestWindow } from "../support/trace-window";

const authPath = "/__test/profiles/org-member-addition/api/auth";
const root = "/__test/organization-member-addition";
const secret = "compat-test-only-key-not-real-minimum-32chars";

function reactClock(side: string, start: number, pacing: number) {
  const token = `${side}-session-token`;
  const userId = `${side}-react-user`;
  const organizationId = `${side}-organization`;
  const signature = createHmac("sha256", secret).update(token).digest("base64");
  const cookie = `better-auth.session_token=${encodeURIComponent(`${token}.${signature}`)}`;
  const date = (offset: number) => new Date(start + offset).toISOString();
  const creation = 200 + pacing;
  const deletion = 400 + pacing;
  const session = (activeOrganizationId: string | null, updatedAt: number) => ({
    user: { id: userId },
    session: {
      id: `${side}-session`,
      token,
      userId,
      activeOrganizationId,
      createdAt: date(2),
      expiresAt: date(604800002),
      updatedAt: date(updatedAt),
    },
  });
  const traces: TraceEntry[] = [];
  const windows: RequestWindow[] = [];
  const record = (
    method: string,
    path: string,
    body: unknown,
    offset: number,
    details: Partial<RequestWindow>,
  ) => {
    traces.push({
      actor: "react",
      method,
      path: `/api/auth/${path}`,
      requestBodyShape: null,
      responseStatus: 200,
      responseHeaders: {},
      responseCookies: {},
      responseBodyShape: null,
      responseBody: body,
    });
    windows.push({
      startedAt: start + offset,
      finishedAt: start + offset + 10,
      inputDates: {},
      ...details,
    });
  };
  const issued = session(null, 2);
  const created = session(organizationId, creation + 2);
  const deleted = session(null, deletion + 2);
  const organization = { id: organizationId, name: "React Organization", slug: "react-org" };
  record("POST", "sign-up/email", { user: issued.user, token }, 0, { issuedSessionCookie: cookie });
  record("GET", "get-session", issued, 40, { sessionCookie: cookie });
  record(
    "POST",
    "organization/create",
    {
      ...organization,
      members: [{ id: `${side}-member`, userId, organizationId, role: "owner" }],
    },
    creation,
    {
      sessionCookie: cookie,
      organizationSessionWrite: {
        kind: "create",
        name: organization.name,
        slug: organization.slug,
      },
    },
  );
  record("GET", "get-session", created, creation + 30, { sessionCookie: cookie });
  record("GET", "get-session", structuredClone(created), creation + 70, { sessionCookie: cookie });
  record("POST", "organization/delete", organization, deletion, {
    sessionCookie: cookie,
    organizationSessionWrite: { kind: "delete", organizationId },
  });
  record("GET", "get-session", deleted, deletion + 30, { sessionCookie: cookie });
  return { traces, windows, issued, created, deleted, date };
}

test("React session timestamps bind to their own signed organization create and delete", () => {
  const base = Date.UTC(2026, 11, 3);
  const left = reactClock("left", base, 0);
  const rightStartedAt = base + 10_000;
  const right = reactClock("right", rightStartedAt, 3_200);
  const context = {
    leftBaseURL: "http://localhost:3001",
    rightBaseURL: "http://localhost:3002",
    leftStartedAt: base,
    rightStartedAt,
    sessionCookieSecret: secret,
    leftRequestWindows: left.windows,
    rightRequestWindows: right.windows,
  } satisfies ComparisonContext;
  expect(
    compareValues({ traces: left.traces }, { traces: right.traces }, context).map(
      ({ path }) => path,
    ),
  ).toEqual([
    "traces.3.responseBody.session.updatedAt",
    "traces.4.responseBody.session.updatedAt",
    "traces.6.responseBody.session.updatedAt",
  ]);
  expect(
    compareValues(
      { traces: left.traces },
      { traces: right.traces },
      {
        ...context,
        reactOrganizationSessionClock: true,
      },
    ),
  ).toEqual([]);

  for (const [label, target, alter] of [
    [
      "stale create timestamp",
      3,
      (state: ReturnType<typeof reactClock>) => {
        state.created.session.updatedAt = state.issued.session.updatedAt;
      },
    ],
    [
      "stale delete timestamp",
      6,
      (state: ReturnType<typeof reactClock>) => {
        state.deleted.session.updatedAt = state.created.session.updatedAt;
      },
    ],
    [
      "timestamp belongs to read",
      6,
      (state: ReturnType<typeof reactClock>) => {
        state.deleted.session.updatedAt = state.date(432);
      },
    ],
    [
      "forged writer cookie",
      6,
      (state: ReturnType<typeof reactClock>) => {
        state.windows[5]!.sessionCookie += "invalid";
      },
    ],
    [
      "link to another organization",
      6,
      (state: ReturnType<typeof reactClock>) => {
        state.windows[5]!.organizationSessionWrite = {
          kind: "delete",
          organizationId: "another-org",
        };
      },
    ],
    [
      "unrelated session row",
      6,
      (state: ReturnType<typeof reactClock>) => {
        state.deleted.session.id = "another-session";
      },
    ],
    [
      "no create activation evidence",
      3,
      (state: ReturnType<typeof reactClock>) => {
        delete state.windows[2]!.organizationSessionWrite;
      },
    ],
    [
      "changed expiry",
      6,
      (state: ReturnType<typeof reactClock>) => {
        state.deleted.session.expiresAt = state.date(604800003);
      },
    ],
  ] as const) {
    // Keep clocks close so the generic timestamp tolerance cannot detect the tampering.
    const altered = reactClock("right", rightStartedAt, 0);
    alter(altered);
    const differences = compareValues(
      { traces: left.traces },
      { traces: altered.traces },
      {
        ...context,
        rightRequestWindows: altered.windows,
        reactOrganizationSessionClock: true,
      },
    );
    expect(differences, label).toContainEqual({
      path: `traces.${target}.responseBody.session.updatedAt`,
      reason: "React session update lacks its signed organization write clock",
    });
  }
});

type SessionContext = {
  session: {
    id: string;
    token: string;
    userId: string;
    activeOrganizationId?: string | null;
    createdAt: string;
    expiresAt: string;
    updatedAt: string;
  };
  user: { id: string };
};
type AdditionState = {
  receipts: [
    { phase: string; user: { id: string }; organization: { id: string } },
    { phase: string; context: { session: SessionContext } },
    { phase: string },
  ];
};

async function capture(delay: number) {
  const fixture = await startFixture({
    directory: `/tmp/better-auth-363-clock-${crypto.randomUUID()}`,
    runId: crypto.randomUUID(),
    role: "source",
    inventoryPath: "/tmp/better-auth-363-unused-inventory.json",
  });
  try {
    const traces: TraceEntry[] = [];
    const startedAt = Date.now();
    // Real request pacing makes scenario-relative dates differ; no SQL or
    // recorded request clocks are rewritten to manufacture the regression.
    await setTimeout(delay);
    async function actor(name: string) {
      const transport = createTracingFetch(fixture.url, name, traces, authPath);
      const client = createAuthClient({
        baseURL: fixture.url,
        fetchOptions: { customFetchImpl: transport },
      });
      const signup = await client.signUp.email({
        name,
        email: `${name}@addition-clock.local`,
        password: "password123",
      });
      expect(signup.error).toBeNull();
      return { client, transport, user: signup.data!.user };
    }
    const owner = await actor("owner");
    const target = await actor("target");
    const foreign = await actor("foreign");
    async function organization(actor: typeof owner, name: string) {
      const created = await actor.client.$fetch<{ id: string }>("/organization/create", {
        method: "POST",
        body: { name, slug: name },
      });
      expect(created.error).toBeNull();
      return created.data!;
    }
    const org = await organization(owner, "target-org");
    await organization(foreign, "foreign-org");
    const team = await owner.client.$fetch<{ id: string }>("/organization/create-team", {
      method: "POST",
      body: { organizationId: org.id, name: "target-team" },
    });
    expect(team.error).toBeNull();
    const siblingTransport = createTracingFetch(fixture.url, "foreign-sibling", traces, authPath);
    const siblingClient = createAuthClient({
      baseURL: fixture.url,
      fetchOptions: { customFetchImpl: siblingTransport },
    });
    expect(
      (
        await siblingClient.signIn.email({
          email: "foreign@addition-clock.local",
          password: "password123",
        })
      ).error,
    ).toBeNull();
    const selected = await foreign.client.getSession();
    const sibling = await siblingClient.getSession();
    expect(selected.error).toBeNull();
    expect(sibling.error).toBeNull();
    expect(selected.data!.session.token).not.toBe(sibling.data!.session.token);
    const physical = await readUserState(fixture.url, { userId: foreign.user.id });
    const physicalObservations: PhysicalObservation[] = [
      {
        kind: "session",
        owner: foreign.user.id,
        body: structuredClone(physical),
        digest: createHash("sha256").update(JSON.stringify(physical)).digest("hex"),
      },
    ];
    async function control(path: string, body?: unknown) {
      const response = await foreign.transport(
        `${fixture.url}${root}/${path}`,
        body
          ? {
              method: "POST",
              headers: { "content-type": "application/json" },
              body: JSON.stringify(body),
            }
          : {},
      );
      expect(response.status).toBe(200);
      return response.json();
    }
    await control("configure", { mode: "record" });
    await control("server", {
      profile: "org-member-addition-team-callback",
      useHeaders: true,
      body: {
        organizationId: org.id,
        userId: target.user.id,
        role: "member",
        teamId: team.data!.id,
      },
    });
    const state = (await control("state")) as AdditionState;
    expect(state.receipts.map((receipt: { phase: string }) => receipt.phase)).toEqual([
      "before-add",
      "team-limit",
      "after-add",
    ]);
    expect(state.receipts[1].context.session).toEqual(
      normalizeClientValue(selected.data) as SessionContext,
    );
    return {
      baseURL: fixture.url,
      startedAt,
      finishedAt: Date.now(),
      physicalObservations,
      windows: traces.map((trace) => trace[requestWindow]),
      value: {
        observation: {
          selected: normalizeClientValue(selected.data) as SessionContext,
          sibling: normalizeClientValue(sibling.data) as SessionContext,
          state,
          physical,
        },
        traces,
      },
    };
  } finally {
    await fixture.stop();
  }
}

test("actual organization callback clocks require the exact signed session and authenticated organization write", async () => {
  const left = await capture(0);
  const right = await capture(2200);
  const context = {
    leftBaseURL: left.baseURL,
    rightBaseURL: right.baseURL,
    leftStartedAt: left.startedAt,
    rightStartedAt: right.startedAt,
    leftFinishedAt: left.finishedAt,
    rightFinishedAt: right.finishedAt,
    leftRequestWindows: left.windows,
    rightRequestWindows: right.windows,
    leftPhysicalObservations: left.physicalObservations,
    rightPhysicalObservations: right.physicalObservations,
    sessionCookieSecret: secret,
  } satisfies ComparisonContext;
  expect(
    Math.abs(
      Date.parse(left.value.observation.selected.session.updatedAt) -
        left.startedAt -
        (Date.parse(right.value.observation.selected.session.updatedAt) - right.startedAt),
    ),
  ).toBeGreaterThan(1500);
  expect(compareValues(left.value, right.value, context)).toEqual([]);

  for (const mutation of [
    "token",
    "user",
    "organization",
    "sibling",
    "foreign",
    "updatedAt",
    "createdAt",
    "expiresAt",
    "create-cookie",
    "read-cookie",
    "create-owner",
    "missing-create",
  ]) {
    const altered = structuredClone(right.value);
    const clocks = structuredClone(context);
    const selected = altered.observation.selected;
    const read = altered.traces.findLastIndex(
      (trace) => trace.actor === "foreign" && trace.path === `${authPath}/get-session`,
    );
    const create = altered.traces.findLastIndex(
      (trace) => trace.actor === "foreign" && trace.path === `${authPath}/organization/create`,
    );
    if (mutation === "token") selected.session.token = "unissued-token";
    if (mutation === "user") selected.session.userId = "unissued-user";
    if (mutation === "organization") {
      selected.session.activeOrganizationId = altered.observation.state.receipts[0].organization.id;
    }
    if (mutation === "sibling") {
      selected.session = structuredClone(altered.observation.sibling.session);
    }
    if (mutation === "foreign") {
      selected.session.userId = altered.observation.state.receipts[0].user.id;
      selected.user = structuredClone(altered.observation.state.receipts[0].user);
    }
    if (mutation === "updatedAt" || mutation === "createdAt" || mutation === "expiresAt") {
      selected.session[mutation] = new Date(
        Date.parse(selected.session[mutation]) + 60000,
      ).toISOString();
    }
    // Alter the public row and its callback copy coherently; the unchanged
    // signed issuer and write receipts must independently reject the forgery.
    altered.traces[read]!.responseBody = structuredClone(selected);
    altered.observation.state.receipts[1].context.session = structuredClone(selected);
    if (mutation === "create-cookie") {
      clocks.rightRequestWindows![create]!.sessionCookie =
        clocks.rightRequestWindows![read]!.sessionCookie + "invalid";
    }
    if (mutation === "read-cookie") clocks.rightRequestWindows![read]!.sessionCookie += "invalid";
    if (mutation === "create-owner") {
      (
        altered.traces[create]!.responseBody as { members: { userId: string }[] }
      ).members[0]!.userId = "unrelated-user";
    }
    if (mutation === "missing-create") altered.traces[create]!.responseStatus = 403;
    const differences = compareValues(left.value, altered, clocks);
    expect(
      differences.some(
        (difference) =>
          difference.path === "observation.state.receipts.1.context.session.session.updatedAt",
      ),
      mutation,
    ).toBe(true);
  }
}, 60_000);
