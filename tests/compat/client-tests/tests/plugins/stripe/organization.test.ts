import { expect } from "vitest";

import { assertExactJsonModel } from "../../../support/assurance/exact-json";
import { compatScenario } from "../../../support/scenario";

compatScenario(
  "Stripe syncs organization names and seats and blocks deletion with an active subscription",
  async (ctx) => {
    return assertExactJsonModel(
      {
        name: "Renamed",
        seatsAfterAdd: 2,
        seatsAfterRemove: 1,
        blocked: {
          code: "ORGANIZATION_HAS_ACTIVE_SUBSCRIPTION",
          message: "Cannot delete organization with active subscription",
        },
        organizationStillExists: true,
        calls: [
          "customer:read",
          "customer:rename",
          "subscription:read",
          "subscription:seats:2",
          "subscription:read",
          "subscription:seats:1",
          "subscription:list:first",
          "subscription:list:next",
        ],
      },
      async () => {
        const response = await ctx
          .actor()
          .fetch(`${ctx.baseURL}/api/auth/__test/stripe-organization`);
        expect(response.status).toBe(200);
        return response;
      },
    );
  },
);
