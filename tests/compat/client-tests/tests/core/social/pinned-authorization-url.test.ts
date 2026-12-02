import { RESERVED_AUTHORIZATION_PARAMS } from "@better-auth/core/oauth2";
import { beforeAll, expect } from "vitest";

import {
  type AuthorizationUrlInput,
  publishedAuthorizationUrl,
} from "../../../../reference-server/fixtures/oauth-authorization-urls";
import { assertExactJsonModel } from "../../../support/assurance/exact-json";
import { pinnedPureTests } from "../../../support/assurance/upstream-tests";
import { compatScenario } from "../../../support/scenario";

const suite = await pinnedPureTests(
  "packages/core/src/oauth2/create-authorization-url.test.ts",
  "f997eedd8c2800be6f75bf9cdbe5adc02f6bdfe587a10967b3a6a6236c3e14f9",
  { "./create-authorization-url": ["createAuthorizationURL", "RESERVED_AUTHORIZATION_PARAMS"] },
);

type Observation = Awaited<ReturnType<typeof publishedAuthorizationUrl>>;
const inputs = new Map<string, { input: AuthorizationUrlInput; expected: Observation }>();
function bindings(
  resolve: (input: AuthorizationUrlInput) => Promise<Observation>,
  reserved: readonly string[],
) {
  return {
    expect,
    RESERVED_AUTHORIZATION_PARAMS: reserved,
    async createAuthorizationURL(input: AuthorizationUrlInput) {
      const result = await resolve(input);
      if (typeof result === "string") return new URL(result);
      throw new Error(result.error);
    },
  };
}

beforeAll(async () => {
  const collect = async (input: AuthorizationUrlInput) => {
    const expected = await publishedAuthorizationUrl(input);
    inputs.set(JSON.stringify(input), { input, expected });
    return expected;
  };
  await collect({
    id: "composer",
    options: {
      clientId: ["primary", "secondary"],
      redirectURI: "https://app.example/custom",
      authorizationEndpoint: "https://login.example/override?seed=%2b&&hint=~",
    },
    authorizationEndpoint: "https://login.example/authorize",
    state: "fixed-state",
    redirectURI: "https://app.example/default",
    responseType: "code id_token",
    scopes: ["profile", "openid"],
    scopeJoiner: ",",
    duration: "permanent",
    display: "popup",
    loginHint: "member@example.test",
    nonce: "fixed-nonce",
    prompt: "login",
    hd: "example.test",
    accessType: "offline",
    responseMode: "form_post",
    codeVerifier: "fixture-code-verifier",
    claims: ["organization", "email", "42", "1"],
    additionalParams: { prompt: "select_account", "custom hint": "space + symbol" },
  });
  await collect({
    id: "empty",
    options: { clientId: [] },
    authorizationEndpoint: "https://login.example/authorize",
    redirectURI: "https://app.example/callback",
    state: "fixed-state",
  });
  await suite.runAsync(bindings(collect, RESERVED_AUTHORIZATION_PARAMS), { record: false });
});

compatScenario(
  "the pinned OAuth authorization URL assertions pass for both runtimes",
  async (ctx) => {
    const cases = [...inputs.values()];
    const result = (await assertExactJsonModel(
      {
        urls: cases.map(({ expected }) => expected),
        reserved: [...RESERVED_AUTHORIZATION_PARAMS],
      },
      async () => {
        const response = await ctx.actor().fetch("/api/auth/__test/oauth-authorization-urls", {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify(cases.map(({ input }) => input)),
        });
        expect(response.status).toBe(200);
        return response;
      },
    )) as { reserved: string[]; urls: Observation[] };
    const observations = new Map(
      [...inputs.keys()].map((key, index) => [key, result.urls[index]!]),
    );
    await suite.runAsync(
      bindings(async (input) => {
        const observed = observations.get(JSON.stringify(input));
        if (observed === undefined)
          throw new Error("Missing batched authorization URL observation");
        return observed;
      }, result.reserved),
    );
    return result;
  },
);
