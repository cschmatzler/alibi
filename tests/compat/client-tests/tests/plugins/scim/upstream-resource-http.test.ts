import { expect } from "vitest";

import { replayPinnedTests, selectedPinnedTests } from "../../../support/assurance/upstream-tests";
import { compatScenario, type ScenarioContext } from "../../../support/scenario";

const SCIM_USER_SCHEMA = "urn:ietf:params:scim:schemas:core:2.0:User";
const SCIM_GROUP_SCHEMA = "urn:ietf:params:scim:schemas:core:2.0:Group";
const SCIM_ENTERPRISE_USER_SCHEMA = "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User";
const patchSchema = "urn:ietf:params:scim:api:messages:2.0:PatchOp";
const mediaType = "application/scim+json";
const profilePath = "/__test/profiles/scim/api/auth/scim/v2";

// Matches the fixture data in the pinned null-attribute suites.
const fullUser = {
  schemas: [SCIM_USER_SCHEMA, SCIM_ENTERPRISE_USER_SCHEMA],
  userName: "ada@example.com",
  externalId: "ada",
  title: "Engineer",
  name: {
    formatted: "Ada Lovelace",
    givenName: "Ada",
    familyName: "Lovelace",
    middleName: "Countess",
  },
  emails: [{ value: "ada@example.com", type: "work", primary: true }],
  addresses: [{ type: "work", streetAddress: "1 Main St", locality: "London" }],
  [SCIM_ENTERPRISE_USER_SCHEMA]: {
    department: "R&D",
    manager: { value: "manager-1", displayName: "Charles" },
  },
};

function resourceFixture(ctx: ScenarioContext, schemas = [SCIM_USER_SCHEMA]) {
  const { fetch } = ctx.actor("pinned-scim-resource");
  async function send(
    method: "GET" | "PATCH" | "POST" | "PUT",
    path: string,
    body?: unknown,
    token: "group-reader" | "other-reader" = "group-reader",
  ) {
    const headers = new Headers({ accept: mediaType, authorization: `Bearer ${token}` });
    if (body !== undefined) headers.set("content-type", mediaType);
    const response = await fetch(`${profilePath}${path}`, {
      method,
      headers,
      body: body === undefined ? undefined : JSON.stringify(body),
    });
    return { status: response.status, resource: await response.json() };
  }
  async function createUser(body: Record<string, unknown>) {
    const { status, resource } = await send("POST", "/Users", { schemas, ...body });
    expect(status, JSON.stringify(resource)).toBe(201);
    return resource;
  }
  function patch(path: string, operations: unknown[]) {
    return send("PATCH", path, { schemas: [patchSchema], Operations: operations });
  }
  return { send, createUser, patch };
}

const nullAttributePath = "packages/scim/src/scim-null-attributes.test.ts";
const nullAttributeDigest = "7fd3e72cc7f19bfa4108fbb5f3fce0d25b4690330b20e9c1c80623e6bf18487e";
const nullCases = [
  ...(await selectedPinnedTests(
    nullAttributePath,
    nullAttributeDigest,
    "SCIM null attributes on create and replace",
  )),
  ...(await selectedPinnedTests(nullAttributePath, nullAttributeDigest, "SCIM PATCH null values")),
];
const casingCases = await selectedPinnedTests(
  "packages/scim/src/scim-attribute-names.test.ts",
  "c2e668615234bda09e4f325f257f725e4e06097bb48965da434964158c006dfb",
  "SCIM attribute names are case-insensitive",
  [
    "applies User attributes sent with different letter case",
    "deactivates a User through a PUT that sends Active",
    "rejects Active: null and keys that differ only by letter case",
    "applies PATCH values whose keys use different letter case",
    "applies Group attributes and members sent with different letter case",
    "normalizes Microsoft Entra string Booleans sent under a differently cased key",
    "applies differently cased keys under pathless alias and qualified paths",
  ],
);
for (const [cases, schemas] of [
  [nullCases, [SCIM_USER_SCHEMA]],
  [casingCases, [SCIM_USER_SCHEMA, SCIM_ENTERPRISE_USER_SCHEMA]],
] as const) {
  for (const test of cases) {
    compatScenario(`pinned ${test.name}`, async (ctx) => {
      await replayPinnedTests([test], {
        createFixture: () => resourceFixture(ctx, [...schemas]),
        expect,
        fullUser,
        SCIM_USER_SCHEMA,
        SCIM_GROUP_SCHEMA,
        SCIM_ENTERPRISE_USER_SCHEMA,
      });
    });
  }
}

async function filterFixture(ctx: ScenarioContext) {
  const { createUser, send } = resourceFixture(ctx);
  const ada = await createUser({
    userName: "ada.login@example.com",
    externalId: "entra-ada",
    emails: [
      { value: "ada.home@example.com", type: "home", primary: true },
      { value: "ada.work@example.com", type: "other" },
      { value: "ada.alias@example.com", type: "work" },
    ],
  });
  const grace = await createUser({
    userName: "grace.login@example.com",
    externalId: "entra-grace",
    emails: [{ value: "grace.work@example.com", type: "work", primary: true }],
  });
  async function createGroup(
    body: Record<string, unknown>,
    token?: "group-reader" | "other-reader",
  ) {
    const response = await send(
      "POST",
      "/Groups",
      { schemas: [SCIM_GROUP_SCHEMA], ...body },
      token,
    );
    expect(response.status, JSON.stringify(response.resource)).toBe(201);
    return response.resource;
  }
  const platformGroup = await createGroup({ displayName: "MyPlatform BA SCIM - Admins" });
  const partnerPlatformGroup = await createGroup(
    { displayName: "MyPlatform BA SCIM - Admins" },
    "other-reader",
  );
  const quotedGroupName = 'Research and Development - "Admins"';
  const quotedGroup = await createGroup({
    externalId: "research-and-development-admins",
    displayName: quotedGroupName,
  });
  async function list(path: string, filter: string, token?: "group-reader" | "other-reader") {
    const { status, resource } = await send(
      "GET",
      `${path}?${new URLSearchParams({ filter })}`,
      undefined,
      token,
    );
    return { status, body: resource };
  }
  return {
    ada,
    grace,
    partnerPlatformGroup,
    platformGroup,
    quotedGroup,
    quotedGroupName,
    listUsers: (filter: string) => list("/Users", filter),
    listGroups: (
      filter: string,
      token: "test-scim-token" | "partner-scim-token" = "test-scim-token",
    ) => list("/Groups", filter, token === "partner-scim-token" ? "other-reader" : "group-reader"),
  };
}

const filterCases = await selectedPinnedTests(
  "packages/scim/src/scim-filter-interoperability.test.ts",
  "bbde46d4103f6f864bac4d58531bc5d0cb776a75d8477338334ad9507a23ab1f",
  "SCIM provider filter interoperability",
);
for (const test of filterCases) {
  compatScenario(`pinned ${test.name}`, async (ctx) => {
    await replayPinnedTests([test], { expect, createFilterFixture: () => filterFixture(ctx) });
  });
}
