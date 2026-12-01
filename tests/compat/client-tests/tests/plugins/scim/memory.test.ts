import { expect } from "vitest";

import { compatScenario } from "../../../support/scenario";

const userSchema = "urn:ietf:params:scim:schemas:core:2.0:User";
const groupSchema = "urn:ietf:params:scim:schemas:core:2.0:Group";
const patchSchema = "urn:ietf:params:scim:api:messages:2.0:PatchOp";

for (const [profile, title] of [
  [
    "scim-memory",
    "SCIM with explicit memory storage provisions resources and retires managed credentials",
  ],
  ["scim-no-db", "SCIM without a database uses ephemeral resources and managed credentials"],
] as const) {
  compatScenario(title, async (ctx) => {
    const actor = ctx.actor("provisioner", profile);
    const domain = ctx.uniqueToken("memory-domain");
    const control = (operation: string, body: unknown) =>
      actor.fetch(`${ctx.baseURL}/__test/server-api/${profile}`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ operation, body }),
      });
    const body = {
      creationRequestId: ctx.uniqueToken("memory-request"),
      provisioningDomainId: domain,
      actorId: "operator",
      scopes: ["scim.users.read", "scim.users.write", "scim.groups.read", "scim.groups.write"],
      expiresAt: "2035-01-02T03:04:05.678Z",
    };
    const creation = await control("create", body);
    expect(creation.status).toBe(200);
    expect(creation.headers.get("cache-control")).toBe("no-store");
    const first = await creation.json();
    expect(first.connection.status).toBe("active");
    expect(first.token).toMatch(/^ba_scim_credential_[\w-]{32}\.[\w-]{48}$/);
    const connection = {
      connectionId: first.connection.connectionId,
      provisioningDomainId: domain,
    };
    expect((await control("create", body)).status).toBe(409);

    const request = (path: string, token: string, method = "GET", json?: unknown) =>
      actor.fetch(`${ctx.baseURL}/api/auth/scim/v2/${path}`, {
        method,
        headers: {
          accept: "application/scim+json",
          authorization: `Bearer ${token}`,
          ...(json !== undefined && { "content-type": "application/scim+json" }),
        },
        body: json === undefined ? undefined : JSON.stringify(json),
      });

    const userName = ctx.uniqueEmail("memory-scim");
    const user = {
      schemas: [userSchema],
      userName,
      displayName: "Memory member",
      externalId: ctx.uniqueToken("scim-source"),
    };
    const createdUser = await request("Users", first.token, "POST", user);
    expect(createdUser.status).toBe(201);
    const storedUser = await createdUser.json();
    expect(storedUser.id).toMatch(/^[a-zA-Z0-9]{32}$/);
    expect(storedUser).toMatchObject({ userName, displayName: user.displayName, active: true });
    const duplicate = await request("Users", first.token, "POST", user);
    expect(duplicate.status).toBe(409);
    expect(await duplicate.json()).toMatchObject({ scimType: "uniqueness" });

    const groupBody = {
      schemas: [groupSchema],
      displayName: "Memory group",
      members: [{ value: storedUser.id }],
    };
    const createdGroup = await request("Groups", first.token, "POST", groupBody);
    expect(createdGroup.status).toBe(201);
    const group = await createdGroup.json();
    expect(group.members).toMatchObject([{ value: storedUser.id, display: user.displayName }]);
    const groupPath = `Groups/${encodeURIComponent(group.id)}`;
    const patchedGroup = await request(groupPath, first.token, "PATCH", {
      schemas: [patchSchema],
      Operations: [{ op: "replace", path: "displayName", value: "Renamed group" }],
    });
    expect(patchedGroup.status).toBe(200);
    const patch = await patchedGroup.json();
    expect(patch).toMatchObject({ displayName: "Renamed group", members: group.members });

    const credentials = await control("rotate", {
      ...connection,
      actorId: "rotation",
      scopes: ["scim.groups.read"],
      expiresAt: body.expiresAt,
    });
    expect(credentials.status).toBe(200);
    const second = await credentials.json();
    expect(second.credential.credentialId).not.toBe(first.credential.credentialId);
    expect((await request("Users", second.token)).status).toBe(403);
    const observed = await request(groupPath, second.token);
    expect(observed.status).toBe(200);
    expect(await observed.json()).toEqual(patch);
    expect(
      (
        await control("revoke", {
          ...connection,
          credentialId: first.credential.credentialId,
          actorId: "revocation",
        })
      ).status,
    ).toBe(200);
    expect((await request("Users", first.token)).status).toBe(401);

    const retirement = await control("decommission", { ...connection, actorId: "retirement" });
    expect(retirement.status).toBe(200);
    const retired = await retirement.json();
    expect(retired).toMatchObject({
      connection: { status: "decommissioned" },
      decommission: { status: "complete", retryAfter: null },
    });
    expect((await request(groupPath, second.token)).status).toBe(401);

    const eventResponse = await control("events", {
      ...connection,
      limit: 3,
      offset: 1,
      sortDirection: "desc",
    });
    expect(eventResponse.status).toBe(200);
    const { events, total } = await eventResponse.json();
    expect(total).toBe(6);
    const eventSummary = events.map(({ sequence, type }: { sequence: number; type: string }) => ({
      sequence,
      type,
    }));
    expect(eventSummary).toEqual([
      { sequence: 5, type: "connection.decommissioning" },
      { sequence: 4, type: "credential.revoked" },
      { sequence: 3, type: "credential.rotated" },
    ]);
    return { status: retired.connection.status, eventSummary, total };
  });
}
