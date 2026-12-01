import { expect } from "vitest";

import { compatScenario } from "../../../support/scenario";

compatScenario("SCIM HTTP accepts Entra string booleans on User mutations", async (ctx) => {
  const actor = ctx.actor();
  const schema = "urn:ietf:params:scim:schemas:core:2.0:User";
  const patchSchema = "urn:ietf:params:scim:api:messages:2.0:PatchOp";
  const http = (method: string, id = "", body?: unknown) =>
    actor.fetch(`${ctx.baseURL}/__test/profiles/scim/api/auth/scim/v2/Users${id}`, {
      method,
      headers: { "content-type": "application/scim+json", authorization: "Bearer group-reader" },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
  const input = {
    schemas: [schema],
    userName: ctx.uniqueEmail("entra-user"),
    Active: "FaLsE",
    EMAILS: [
      { value: "work@example.com", type: "work", Primary: "False" },
      { value: "home@example.com", type: "home", Primary: "TRUE" },
    ],
    phoneNumbers: [
      { value: "+12025550123", type: "work", primary: "True" },
      { value: "+12025550124", type: "home", primary: "False" },
    ],
    addresses: [{ formatted: "One Example Road", type: "work", primary: "true" }],
    roles: [{ value: "reader", type: "work", primary: "true" }],
    entitlements: [{ value: "license", type: "work", primary: "true" }],
  };
  const created = await http("POST", "", input);
  expect(created.status).toBe(201);
  const user = (await created.json()) as { id: string };
  expect(user).toMatchObject({
    active: false,
    emails: [
      { value: "work@example.com", type: "work", primary: false },
      { value: "home@example.com", type: "home", primary: true },
    ],
    phoneNumbers: [{ primary: true }, { primary: false }],
    addresses: [{ primary: true }],
    roles: [{ primary: true }],
    entitlements: [{ primary: true }],
  });

  const path = `/${user.id}`;
  const replaced = await http("PUT", path, { ...input, Active: "TrUe" });
  expect(replaced.status).toBe(200);
  expect(await replaced.json()).toMatchObject({ id: user.id, active: true });

  const patch = (Operations: unknown[]) =>
    http("PATCH", path, { schemas: [patchSchema], Operations });
  const patched = await patch([
    { op: "replace", path: `${schema}:ACTIVE`, value: "False" },
    { op: "replace", path: 'phoneNumbers [type eq "home"] . primary', value: "TRUE" },
    {
      op: "replace",
      path: 'addresses[type eq "work"]',
      value: { formatted: "One Example Road", Primary: "false" },
    },
    { op: "replace", value: { roles: [{ value: "editor", primary: "true" }] } },
    { op: "replace", path: "displayName", value: "True" },
  ]);
  const persisted = await patched.json();
  expect(patched.status, JSON.stringify(persisted)).toBe(200);
  expect(persisted).toMatchObject({
    id: user.id,
    active: false,
    displayName: "True",
    phoneNumbers: [{ primary: false }, { primary: true }],
    addresses: [{ primary: false }],
    roles: [{ value: "editor", primary: true }],
  });
  for (const value of [" true", "false ", "1", "yes"]) {
    const response = await patch([{ op: "replace", value: { active: value } }]);
    expect(response.status).toBe(400);
    expect(await response.json()).toMatchObject({ scimType: "invalidValue" });
  }
  const read = await http("GET", path);
  expect(read.status).toBe(200);
  expect(await read.json()).toEqual(persisted);
  return { user, persisted };
});
