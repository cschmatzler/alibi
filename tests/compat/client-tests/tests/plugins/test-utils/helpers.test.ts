import { expect } from "vitest";

import { assertExactJsonModel } from "../../../support/assurance/exact-json";
import { compatScenario } from "../../../support/scenario";

compatScenario(
  "test helpers create signed sessions and capture verification codes",
  async (ctx) => {
    const cookie = {
      name: "test-utils-token",
      path: "/",
      sameSite: "Strict",
      httpOnly: true,
      secure: false,
      hasExpiry: true,
    };
    const expected = {
      factoryCalls: ["user"],
      defaultIdLengths: [
        [32, 32, 32],
        [24, 24, null],
        [24, 24, 24],
      ],
      draftPersisted: false,
      draft: {
        id: "fixture-user",
        name: "Test User",
        email: "helpers@example.test",
        verified: true,
      },
      login: {
        userMatches: true,
        ownerMatches: true,
        tokenMatches: true,
        cookieMatches: true,
        accepted: true,
        independent: true,
      },
      cookies: [
        { ...cookie, domain: "localhost" },
        { ...cookie, domain: "browser.example" },
      ],
      organization: {
        name: "Fixture Team",
        validSlug: true,
        memberRole: "member",
        generatedMemberId: true,
        ownerMatches: true,
        memberPersisted: true,
        memberDeleted: true,
        deleted: true,
      },
      otp: "123456",
      cleared: true,
      userDeleted: true,
    };
    return assertExactJsonModel(expected, async () => {
      const response = await ctx.actor().fetch(`${ctx.baseURL}/api/auth/__test/test-utils`);
      expect(response.status).toBe(200);
      return response;
    });
  },
);

compatScenario(
  "test helper defaults preserve cookie attributes and opt-in verification captures",
  async (ctx) => {
    const expected = {
      hasOrganizationHelpers: false,
      capturesByDefault: false,
      organization: { name: "", defaultSlug: true },
      cookie: {
        name: "__Secure-better-auth.session_token",
        domain: "[::1]",
        path: "/",
        sameSite: "None",
        httpOnly: false,
        secure: true,
        hasExpiry: false,
      },
      otp: ["123456", "234567", "345678", "456789", "567890", null],
    };
    return assertExactJsonModel(expected, async () => {
      const response = await ctx
        .actor()
        .fetch(`${ctx.baseURL}/api/auth/__test/test-utils/defaults`);
      expect(response.status).toBe(200);
      return response;
    });
  },
);
