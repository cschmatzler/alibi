import { expect } from "vitest";

import { pinnedPureTests, replayPinnedTests } from "../../../support/assurance/upstream-tests";
import { compatScenario, type ScenarioContext } from "../../../support/scenario";

const imports = {
  "better-auth": ["betterAuth"],
  "better-auth/adapters/memory": ["memoryAdapter"],
  ".": ["scim"],
};
const entra = await pinnedPureTests(
  "packages/scim/src/scim-entra-conformance.test.ts",
  "8ecf23290b5a154286fdb4c22ad812228a521e8513456eda77b563958c41b408",
  imports,
  ["createSCIMRequest", "readJSON", "createUser", "patchUser"],
  undefined,
  ["createEntraFixture"],
);
const projection = await pinnedPureTests(
  "packages/scim/src/scim-attribute-projection.test.ts",
  "a8c7224a26120883b98687baefdbb3f75474b52b0d7efea8b3825b1e395e5850",
  imports,
  ["createUserAndGroup"],
  undefined,
  ["createFixture"],
);
const http = await pinnedPureTests(
  "packages/scim/src/scim-http-contract.test.ts",
  "9fa1f8e656b0756778498d7342f26dae831ffa136948cc05ed19003382f6749a",
  imports,
  ["createUserRequest", "readJson", "expectSCIMError"],
  (parts) => parts.at(-1) !== "returns a challenged SCIM error for %s authentication",
  ["createSCIMAuth"],
);

type Dispatch = {
  headers: HeadersInit;
  body?: unknown;
  params?: Record<string, string>;
  query?: Record<string, string>;
};

function scimBoundary(ctx: ScenarioContext, sourceToken: string) {
  const { fetch } = ctx.actor("pinned-scim-contract");
  const headers = { authorization: `Bearer ${sourceToken}` };
  let legacyGroupSchema = false;

  function control(operation: string, input: unknown) {
    return fetch(`/__test/server-api/scim?operation=${operation}`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(input),
    });
  }

  function createAuth(acceptLegacyGroupSchema = false) {
    async function configure() {
      if (acceptLegacyGroupSchema === legacyGroupSchema) return;
      const response = await control("configure-entra-group-compatibility", {
        enabled: acceptLegacyGroupSchema,
      });
      expect(response.status).toBe(200);
      legacyGroupSchema = acceptLegacyGroupSchema;
    }

    const direct =
      (operation: string) =>
      async ({ headers: authHeaders, ...input }: Dispatch) => {
        if (new Headers(authHeaders).get("authorization") !== headers.authorization) {
          throw new Error("Unrecognized pinned SCIM direct-call credential");
        }
        await configure();
        const response = await control(operation, {
          ...input,
          query: input.query ?? {},
          token: "group-reader",
        });
        expect(response.ok, await response.clone().text()).toBe(true);
        return response.json();
      };

    return {
      api: {
        createSCIMUser: direct("createSCIMUser"),
        createSCIMGroup: direct("createSCIMGroup"),
        getSCIMUser: direct("getSCIMUser"),
        getSCIMGroup: direct("getSCIMGroup"),
        listSCIMUsers: direct("listSCIMUsers"),
        listSCIMGroups: direct("listSCIMGroups"),
        replaceSCIMGroup: direct("replaceSCIMGroup"),
      },
      async handler(request: Request) {
        const url = new URL(request.url);
        if (
          url.origin !== "http://localhost:3000" ||
          !url.pathname.startsWith("/api/auth/scim/v2/")
        ) {
          throw new Error(`Unrecognized pinned SCIM request path: ${request.url}`);
        }
        const requestHeaders = new Headers(request.headers);
        if (requestHeaders.get("authorization") === headers.authorization) {
          requestHeaders.set("authorization", "Bearer group-reader");
        }
        await configure();
        return fetch(`/__test/profiles/scim${url.pathname}${url.search}`, {
          method: request.method,
          headers: requestHeaders,
          body: request.body ? await request.arrayBuffer() : undefined,
          credentials: "omit",
          redirect: "manual",
        });
      },
    };
  }

  return { headers, createAuth };
}

for (const test of entra.cases) {
  compatScenario(`pinned ${test.name}`, async (ctx) => {
    const { createAuth } = scimBoundary(ctx, "entra-token");
    await replayPinnedTests([test], { expect, createEntraFixture: () => ({ auth: createAuth() }) });
  });
}

for (const test of projection.cases) {
  compatScenario(`pinned ${test.name}`, async (ctx) => {
    const { headers, createAuth } = scimBoundary(ctx, "test-scim-token");
    await replayPinnedTests([test], {
      expect,
      createFixture: () => ({ auth: createAuth(), headers }),
    });
  });
}

for (const test of http.cases) {
  compatScenario(`pinned ${test.name}`, async (ctx) => {
    const { createAuth } = scimBoundary(ctx, "active-scim-token");
    await replayPinnedTests([test], {
      expect,
      createSCIMAuth(credentials?: unknown, compatibility?: unknown) {
        if (
          credentials !== undefined ||
          (compatibility !== undefined &&
            JSON.stringify(compatibility) !==
              JSON.stringify({ microsoftEntra: { acceptLegacyGroupSchema: true } }))
        ) {
          throw new Error("Unrecognized pinned SCIM fixture configuration");
        }
        return createAuth(compatibility !== undefined);
      },
    });
  });
}
