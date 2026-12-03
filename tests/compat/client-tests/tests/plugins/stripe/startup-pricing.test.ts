import { expect } from "vitest";

import { compatScenario } from "../../../support/scenario";

const requiresOrganization = {
  level: "error",
  message:
    "seatPriceId is configured on a plan but stripe organization option is not enabled. Seat-based billing requires `organization: { enabled: true }` in stripe plugin options.",
};
const rejectedPlans = {
  level: "error",
  message: "Failed to resolve plans for seat pricing validation: Fixture plan source failed",
};

compatScenario(
  "Stripe startup checks seat prices without awaiting a pending plan source",
  async (ctx) => {
    const expectedJson = [false, true].flatMap((organizations) =>
      ["no-subscriptions", "empty-price", "static", "deferred", "rejected"].map((mode) => {
        const calls = !organizations && (mode === "deferred" || mode === "rejected") ? 1 : 0;
        const logsBeforeRelease = !organizations && mode === "static" ? [requiresOrganization] : [];
        const logs = organizations
          ? []
          : mode === "deferred"
            ? [requiresOrganization]
            : mode === "rejected"
              ? [rejectedPlans]
              : logsBeforeRelease;
        return { organizations, mode, callsBeforeRelease: calls, calls, logsBeforeRelease, logs };
      }),
    );
    const response = await ctx.rawRequest({
      path: "/api/auth/__test/stripe-startup-pricing",
      expectedJson,
    });
    expect(response.status).toBe(200);
    return response.body;
  },
);
