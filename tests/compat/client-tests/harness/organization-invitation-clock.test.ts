import { expect, test } from "vitest";

import { compareValues, type ComparisonContext } from "../support/compare";

const startsAt = Date.parse("2026-01-01T00:00:00Z");
const lifetime = 7_200_000;
const route = "/__test/profiles/org-invite-life/api/auth/organization/invite-member";
const expiry = (start: number) => new Date(start + lifetime + 1).toISOString();
const observation = (side: string, start: number, path = route) => {
  const row = {
    id: `${side}-invitation`,
    organizationId: `${side}-organization`,
    email: "invited@fixture.test",
    expiresAt: expiry(start),
  };
  return {
    observation: { row: { ...row } },
    traces: [{ method: "POST", path, responseStatus: 200, responseBody: row }],
  };
};

test("issued invitation deadlines use the paired request windows and bind their persisted copies", () => {
  const leftRequest = startsAt + 500;
  const rightRequest = startsAt + 5320;
  const context: ComparisonContext = {
    leftBaseURL: "http://localhost:3001",
    rightBaseURL: "http://localhost:3002",
    leftStartedAt: startsAt,
    rightStartedAt: startsAt,
    leftRequestWindows: [{ startedAt: leftRequest, finishedAt: leftRequest + 20, inputDates: {} }],
    rightRequestWindows: [
      { startedAt: rightRequest, finishedAt: rightRequest + 20, inputDates: {} },
    ],
    organizationInvitationLifetimeMs: lifetime,
  };
  const left = observation("left", leftRequest);
  const right = observation("right", rightRequest);
  expect(compareValues(left, right, context)).toEqual([]);

  const shifted = observation("right", rightRequest + 40);
  expect(compareValues(left, shifted, context).map(({ path }) => path)).toContain(
    "traces.0.responseBody.expiresAt",
  );
  const unrelated = observation("right", rightRequest);
  unrelated.observation.row.id = "another-invitation";
  expect(compareValues(left, unrelated, context).map(({ path }) => path)).toContain(
    "observation.row.expiresAt",
  );
});
