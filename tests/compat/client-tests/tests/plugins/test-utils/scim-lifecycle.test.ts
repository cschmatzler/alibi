import { expect } from "vitest";
import { z } from "zod";

import { compatScenario } from "../../../support/scenario";

const checkpoints = [
  "group-created",
  "member-added",
  "okta-member-removed",
  "entra-member-removed",
  "member-restored",
  "user-deactivated",
  "user-reactivated",
  "populated-user-deleted",
  "user-reprovisioned",
  "reprovisioned-member-added",
  "populated-group-deleted",
  "lifecycle-complete",
];

const id = z.string().min(1);
const resource = z.strictObject({ id, location: z.string() });
const receipt = z.strictObject({
  user: resource,
  group: resource,
  reprovisionedUser: z.strictObject({ id }),
  checkpoints: z.array(z.string()),
  failureEnabled: z.literal(false),
});

for (const [name, checkRollback, observeCheckpoints] of [
  ["SCIM test utility runs the lifecycle without a projection failure control", false, true],
  ["SCIM test utility observes the membership projection rollback", true, true],
  ["SCIM test utility runs the lifecycle without a checkpoint observer", false, false],
] as const) {
  compatScenario(name, async (ctx) => {
    const configured = await ctx.rawRequest({
      path: "/__test/server-api/scim?operation=configure-group-create-projection",
      method: "POST",
      json: {},
    });
    expect(configured.status).toBe(200);
    expect(configured.body).toEqual({ configured: true });
    const response = await ctx.rawRequest({
      path: "/__test/server-api/scim/lifecycle",
      method: "POST",
      json: { testId: ctx.uniqueToken("test-utils"), checkRollback, observeCheckpoints },
    });
    expect(response.status, JSON.stringify(response.body)).toBe(200);
    const result = receipt.parse(response.body);
    expect(result.reprovisionedUser.id).not.toBe(result.user.id);
    const baseURL = `${ctx.baseURL}/__test/profiles/scim/api/auth/scim/v2`;
    expect(result.user.location).toBe(`${baseURL}/Users/${encodeURIComponent(result.user.id)}`);
    expect(result.group.location).toBe(`${baseURL}/Groups/${encodeURIComponent(result.group.id)}`);
    const expected = [...(observeCheckpoints ? checkpoints : [])];
    if (checkRollback) expected.splice(1, 0, "failed-add-rolled-back");
    expect(result.checkpoints).toEqual(expected);
    return result;
  });
}
