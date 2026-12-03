import { expect } from "vitest";

import { assertExactJsonModelPayload } from "../../../support/assurance/exact-json";
import { replayPinnedTests, selectedPinnedTests } from "../../../support/assurance/upstream-tests";
import { compatScenario, type ScenarioContext } from "../../../support/scenario";
import {
  assertScimErrorPayload,
  assertScimItemResponse,
  readScimCreatedItem,
  readScimStoredItem,
  withScimItemOccurrence,
} from "./item-response";

const SCIM_USER_SCHEMA = "urn:ietf:params:scim:schemas:core:2.0:User";
const SCIM_GROUP_SCHEMA = "urn:ietf:params:scim:schemas:core:2.0:Group";
const SCIM_ENTERPRISE_USER_SCHEMA = "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User";
const patchSchema = "urn:ietf:params:scim:api:messages:2.0:PatchOp";
const mediaType = "application/scim+json";
const profilePath = "/__test/profiles/scim/api/auth/scim/v2";
type JsonModel = Parameters<typeof assertExactJsonModelPayload>[2];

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

function resourceFixture(
  ctx: ScenarioContext,
  schemas = [SCIM_USER_SCHEMA],
  {
    itemMethod,
    verifyCreate = false,
    verifyNullActive = false,
    verifyGroupPatch = false,
  }: {
    itemMethod?: string;
    verifyCreate?: boolean;
    verifyNullActive?: boolean;
    verifyGroupPatch?: boolean;
  } = {},
) {
  const { fetch } = ctx.actor("pinned-scim-resource");
  let createdUserId: string | undefined;
  let createdGroupId: string | undefined;
  async function send(
    method: "GET" | "PATCH" | "POST" | "PUT",
    path: string,
    body?: Record<string, unknown>,
    token: "group-reader" | "other-reader" = "group-reader",
    expected?: JsonModel,
    itemStep?: "clear-group-attributes" | "reject-null-group-name",
  ) {
    const headers = new Headers({ accept: mediaType, authorization: `Bearer ${token}` });
    if (body !== undefined) headers.set("content-type", mediaType);
    const target = `${profilePath}${path}`;
    const request = () =>
      fetch(target, {
        method,
        headers,
        ...(body === undefined ? {} : { body: JSON.stringify(body) }),
      });
    const rejectsNullActive =
      verifyNullActive &&
      body?.active === null &&
      ((method === "POST" && path === "/Users") ||
        (method === "PUT" && createdUserId !== undefined && path === `/Users/${createdUserId}`));
    const rejectionDetail = rejectsNullActive
      ? "[body.active] Invalid input: expected boolean, received null"
      : itemStep === "reject-null-group-name"
        ? "displayName is required and cannot be removed"
        : undefined;
    const rejectedItemStep =
      itemStep === "reject-null-group-name"
        ? itemStep
        : rejectsNullActive && method === "PUT"
          ? "reject-null-active"
          : undefined;
    let response: Response;
    if (rejectedItemStep) {
      response = await withScimItemOccurrence(
        new URL(target, ctx.baseURL),
        method,
        rejectedItemStep,
        request,
      );
    } else if (method === itemMethod || itemStep === "clear-group-attributes") {
      response = await assertScimItemResponse(
        ctx.baseURL,
        target,
        method,
        headers,
        request,
        itemStep,
      );
    } else {
      response = await request();
    }
    const resource = await response.json();
    if (expected !== undefined) {
      expect(response.status).toBe(200);
      assertExactJsonModelPayload(response, resource, expected);
    }
    if (rejectionDetail !== undefined) {
      assertScimErrorPayload(
        response,
        resource,
        400,
        itemStep === "reject-null-group-name" ? "mutability" : "invalidValue",
        rejectionDetail,
      );
    } else if (
      method === "POST" &&
      ((path === "/Users" && (verifyCreate || verifyNullActive)) ||
        (path === "/Groups" && (verifyCreate || verifyGroupPatch)))
    ) {
      expect(response.status).toBe(201);
      if (!body) throw new Error("Missing submitted SCIM resource");
      const stored = await readScimCreatedItem(
        ctx.baseURL,
        path === "/Users" ? "Users" : "Groups",
        token,
        body,
      );
      assertExactJsonModelPayload(response, resource, stored);
      if (path === "/Users" && verifyNullActive) createdUserId = stored.id;
      if (path === "/Groups" && verifyGroupPatch) createdGroupId = stored.id;
    }
    return { status: response.status, resource };
  }
  async function createUser(body: Record<string, unknown>) {
    const { status, resource } = await send("POST", "/Users", { schemas, ...body });
    expect(status, JSON.stringify(resource)).toBe(201);
    return resource;
  }
  function patch(path: string, operations: { path?: string }[]) {
    let itemStep: "clear-group-attributes" | "reject-null-group-name" | undefined;
    if (verifyGroupPatch) {
      expect(createdGroupId).toBeDefined();
      expect(path).toBe(`/Groups/${createdGroupId}`);
      itemStep =
        operations[0]?.path === "displayName" ? "reject-null-group-name" : "clear-group-attributes";
    }
    return send(
      "PATCH",
      path,
      { schemas: [patchSchema], Operations: operations },
      undefined,
      undefined,
      itemStep,
    );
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
const itemProofMethods = new Map([
  ["still rejects a null active value", "GET"],
  ["rejects null for active and required attributes without applying the PATCH", "GET"],
  ["rejects Active: null and keys that differ only by letter case", "GET"],
  ["clears attributes a PUT sends as null", "PUT"],
  ["treats null Group attributes as unassigned", "PUT"],
  ["deactivates a User through a PUT that sends Active", "PUT"],
  ["clears single-valued attributes a replace or add sets to null", "PATCH"],
  ["clears the null sub-attributes of a complex value and applies the rest", "PATCH"],
  ["clears null attributes in a pathless replace", "PATCH"],
  ["clears null sub-attributes of selected and replaced multi-valued entries", "PATCH"],
  [
    "clears a filtered entry's null sub-attributes when the update also changes its selector",
    "PATCH",
  ],
  ["treats clearing a field on an unmatched filtered entry as a no-op", "PATCH"],
  ["clears null sub-attributes of single-element array values", "PATCH"],
  ["clears Enterprise attributes through the enterprise path alias", "PATCH"],
  ["ignores null read-only attributes in a pathless Group PATCH", "PATCH"],
  ["applies PATCH values whose keys use different letter case", "PATCH"],
  ["applies Group attributes and members sent with different letter case", "PATCH"],
  ["normalizes Microsoft Entra string Booleans sent under a differently cased key", "PATCH"],
  ["applies differently cased keys under pathless alias and qualified paths", "PATCH"],
]);
const createProofCases = new Set([
  "provisions Microsoft Entra's documented create request with top-level null attributes",
  "treats null Group attributes as unassigned",
  "treats null sub-attributes as unassigned",
  "clears attributes a PUT sends as null",
  "clears null sub-attributes of selected and replaced multi-valued entries",
]);
for (const [cases, schemas] of [
  [nullCases, [SCIM_USER_SCHEMA]],
  [casingCases, [SCIM_USER_SCHEMA, SCIM_ENTERPRISE_USER_SCHEMA]],
] as const) {
  for (const test of cases) {
    compatScenario(
      `pinned ${test.name}`,
      async (ctx) => {
        const title = test.name.split(" > ").at(-1)!;
        await replayPinnedTests([test], {
          createFixture: () =>
            resourceFixture(ctx, [...schemas], {
              itemMethod: itemProofMethods.get(title),
              verifyCreate: createProofCases.has(title),
              verifyNullActive: title === "still rejects a null active value",
              verifyGroupPatch: title === "clears Group attributes a PATCH sets to null",
            }),
          expect,
          fullUser,
          SCIM_USER_SCHEMA,
          SCIM_GROUP_SCHEMA,
          SCIM_ENTERPRISE_USER_SCHEMA,
        });
      },
      [],
      30_000,
      test.name.endsWith(
        " > applies differently cased keys under pathless alias and qualified paths",
      )
        ? { scimUserPatchClock: true }
        : undefined,
    );
  }
}

async function filterFixture(ctx: ScenarioContext) {
  const { createUser, send } = resourceFixture(ctx, [SCIM_USER_SCHEMA], { verifyCreate: true });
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
  const [storedAda, storedGrace, storedPlatform, storedPartner, storedQuoted] = await Promise.all([
    readScimStoredItem(ctx.baseURL, "Users", ada.id, "group-reader"),
    readScimStoredItem(ctx.baseURL, "Users", grace.id, "group-reader"),
    readScimStoredItem(ctx.baseURL, "Groups", platformGroup.id, "group-reader"),
    readScimStoredItem(ctx.baseURL, "Groups", partnerPlatformGroup.id, "other-reader"),
    readScimStoredItem(ctx.baseURL, "Groups", quotedGroup.id, "group-reader"),
  ]).then((receipts) => Promise.all(receipts.map((receipt) => receipt.json())));
  const userResults = new Map<string, JsonModel[]>([
    ['userName eq "ada.login@example.com" and externalId eq "entra-ada"', [storedAda]],
    ['userName eq "ada.login@example.com" and externalId eq "entra-grace"', []],
    [
      'urn:ietf:params:scim:schemas:core:2.0:User:userName eq "grace.login@example.com"',
      [storedGrace],
    ],
    ['emails[type eq "work"].value eq "ada.alias@example.com"', [storedAda]],
  ]);
  const platformFilter = 'displayName eq "MyPlatform BA SCIM - Admins"';
  const groupResults = new Map<string, JsonModel[]>([
    [platformFilter, [storedPlatform]],
    [
      `displayName eq ${JSON.stringify(quotedGroupName)} and externalId eq "research-and-development-admins"`,
      [storedQuoted],
    ],
  ]);
  async function list(
    path: string,
    filter: string,
    resources: JsonModel[] | undefined,
    token?: "group-reader" | "other-reader",
  ) {
    const expected = resources && {
      schemas: ["urn:ietf:params:scim:api:messages:2.0:ListResponse"],
      totalResults: resources.length,
      startIndex: 1,
      itemsPerPage: resources.length,
      Resources: resources,
    };
    const { status, resource } = await send(
      "GET",
      `${path}?${new URLSearchParams({ filter })}`,
      undefined,
      token,
      expected,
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
    listUsers: (filter: string) => list("/Users", filter, userResults.get(filter)),
    listGroups: (
      filter: string,
      token: "test-scim-token" | "partner-scim-token" = "test-scim-token",
    ) =>
      token === "partner-scim-token"
        ? list(
            "/Groups",
            filter,
            filter === platformFilter ? [storedPartner] : undefined,
            "other-reader",
          )
        : list("/Groups", filter, groupResults.get(filter)),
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
