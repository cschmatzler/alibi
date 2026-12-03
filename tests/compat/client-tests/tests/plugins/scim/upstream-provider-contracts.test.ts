import { expect } from "vitest";

import { assertExactJsonModelPayload } from "../../../support/assurance/exact-json";
import { pinnedPureTests, replayPinnedTests } from "../../../support/assurance/upstream-tests";
import { compatScenario, type ScenarioContext } from "../../../support/scenario";
import {
  assertScimErrorPayload,
  assertScimItemResponse,
  readScimCreatedItem,
  withScimItemOccurrence,
} from "./item-response";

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

type HttpProof = "duplicate-user" | "duplicate-complex-replace" | "pathless-group-remove";

function scimBoundary(
  ctx: ScenarioContext,
  sourceToken: string,
  proofMethod?: "GET" | "PATCH",
  httpProof?: HttpProof,
) {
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
    let createdId: string | undefined;
    let rejectedReplacement = false;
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
        const resource = await response.json();
        if (httpProof === "pathless-group-remove" && operation === "createSCIMGroup") {
          expect(typeof resource.id).toBe("string");
          createdId = resource.id;
        }
        return resource;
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
        const path = `/__test/profiles/scim${url.pathname}${url.search}`;
        const send = async () =>
          fetch(path, {
            method: request.method,
            headers: requestHeaders,
            body: request.body ? await request.arrayBuffer() : undefined,
            credentials: "omit",
            redirect: "manual",
          });
        if (
          request.method === "POST" &&
          url.pathname === "/api/auth/scim/v2/Users" &&
          (httpProof === "duplicate-complex-replace" || httpProof === "duplicate-user")
        ) {
          const input = (await request.clone().json()) as Record<string, unknown>;
          const response = await send();
          const payload = await response.clone().json();
          if (httpProof === "duplicate-user" && createdId !== undefined) {
            assertScimErrorPayload(
              response,
              payload,
              409,
              "uniqueness",
              "SCIM User userName already exists",
            );
          } else {
            expect(response.status).toBe(201);
            const stored = await readScimCreatedItem(ctx.baseURL, "Users", "group-reader", input);
            assertExactJsonModelPayload(response, payload, stored);
            expect(typeof stored.id).toBe("string");
            createdId = stored.id;
          }
          return response;
        }
        if (httpProof === "duplicate-complex-replace" || httpProof === "pathless-group-remove") {
          expect(createdId).toBeDefined();
          const collection = httpProof === "duplicate-complex-replace" ? "Users" : "Groups";
          expect(url.pathname).toBe(
            `/api/auth/scim/v2/${collection}/${encodeURIComponent(createdId!)}`,
          );
          expect(requestHeaders.get("authorization")).toBe("Bearer group-reader");
          if (request.method === "GET" && httpProof === "duplicate-complex-replace") {
            return assertScimItemResponse(
              ctx.baseURL,
              path,
              request.method,
              requestHeaders,
              send,
              rejectedReplacement ? "read-after-rejected-replace" : "read-before-rejected-replace",
            );
          }
          const replace = httpProof === "duplicate-complex-replace";
          expect(request.method).toBe(replace ? "PUT" : "PATCH");
          const response = await withScimItemOccurrence(
            new URL(path, ctx.baseURL),
            request.method,
            replace ? "reject-duplicate-complex-types" : "reject-pathless-remove",
            send,
          );
          assertScimErrorPayload(
            response,
            await response.clone().json(),
            400,
            replace ? "invalidValue" : "noTarget",
            replace
              ? "[body.phoneNumbers] phoneNumbers cannot contain duplicate defined types"
              : "A pathless remove operation has no target",
          );
          rejectedReplacement = replace;
          return response;
        }
        if (request.method === proofMethod && /\/scim\/v2\/(Users|Groups)\//.test(url.pathname)) {
          return assertScimItemResponse(ctx.baseURL, path, request.method, requestHeaders, send);
        }
        return send();
      },
    };
  }

  return { headers, createAuth };
}

const entraItemProofs = new Set([
  "creates a filtered phone number and keeps the operations bundled with it",
  "creates a filtered address sub-attribute",
  "creates filtered roles and entitlements",
  "creates a filtered email without moving the primary address",
  "creates a single primary value for a quoted primary filter",
  "updates a populated filtered phone number in place",
]);
for (const test of entra.cases) {
  compatScenario(`pinned ${test.name}`, async (ctx) => {
    const proveItem = entraItemProofs.has(test.name.split(" > ").at(-1)!);
    const { createAuth } = scimBoundary(ctx, "entra-token", proveItem ? "PATCH" : undefined);
    await replayPinnedTests([test], { expect, createEntraFixture: () => ({ auth: createAuth() }) });
  });
}

for (const test of projection.cases) {
  compatScenario(`pinned ${test.name}`, async (ctx) => {
    const proveItem = test.name.endsWith(
      " > returns projected resources when PATCH requests response attributes",
    );
    const { headers, createAuth } = scimBoundary(
      ctx,
      "test-scim-token",
      proveItem ? "PATCH" : undefined,
    );
    await replayPinnedTests([test], {
      expect,
      createFixture: () => ({ auth: createAuth(), headers }),
    });
  });
}

const httpProofs = new Map<string, HttpProof>([
  ["returns a SCIM uniqueness error for a duplicate User", "duplicate-user"],
  [
    "rejects case-insensitive duplicate complex types over HTTP PUT without replacing the User",
    "duplicate-complex-replace",
  ],
  ["returns noTarget for a pathless Group remove", "pathless-group-remove"],
]);
for (const test of http.cases) {
  compatScenario(`pinned ${test.name}`, async (ctx) => {
    const proveItem = test.name.endsWith(
      " > accepts the exact classic Entra Group marker only on enabled POST ingress",
    );
    const { createAuth } = scimBoundary(
      ctx,
      "active-scim-token",
      proveItem ? "GET" : undefined,
      httpProofs.get(test.name.split(" > ").at(-1)!),
    );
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
