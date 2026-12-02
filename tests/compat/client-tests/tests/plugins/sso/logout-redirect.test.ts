import { expect } from "vitest";

import { compatScenario } from "../../../support/scenario";
import { samlLogoutFlow } from "./logout-flow";
compatScenario("SSO GET logout ignores optional query signature and retires real proof", (ctx) =>
  samlLogoutFlow(ctx, true, false, false, "redirect"),
);

compatScenario(
  "SSO logout without a message preserves the selected relative error URL",
  async (ctx) => {
    const response = await ctx.actor().fetch(`${ctx.baseURL}/__test/server-api/sso`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      redirect: "manual",
      body: JSON.stringify({
        action: "slo",
        mode: "slo",
        params: { providerId: "logout-provider" },
        body: { RelayState: "/saml+failed?keep=hello%20world&literal=~&#retry" },
      }),
    });
    expect(response.status).toBe(302);
    expect(response.headers.get("location")).toBe(
      "/saml+failed?keep=hello%20world&literal=~&error=invalid_request&error_description=missing_logout_data#retry",
    );
  },
);
