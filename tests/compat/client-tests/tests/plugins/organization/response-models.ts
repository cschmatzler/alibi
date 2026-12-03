import { ORGANIZATION_ERROR_CODES } from "better-auth/client/plugins";
import { parseCookies } from "better-auth/cookies";
import { expect } from "vitest";
import { z } from "zod";

import { assertExactJsonModelPayload } from "../../../support/assurance/exact-json";
import type { ScenarioContext } from "../../../support/scenario";

const timestamp = z.string().transform((source) => new Date(source).toISOString());
const nullable = z.string().nullable();
const organizationRow = z.object({
  id: z.string(),
  name: z.string(),
  slug: z.string(),
  logo: nullable,
  metadata: nullable,
  createdAt: timestamp,
});
const memberRow = z.object({
  id: z.string(),
  organizationId: z.string(),
  userId: z.string(),
  role: z.string(),
  createdAt: timestamp,
});
const invitationRow = z.object({
  id: z.string(),
  organizationId: z.string(),
  email: z.string(),
  role: nullable,
  teamId: nullable,
  status: z.string(),
  inviterId: z.string(),
  expiresAt: timestamp,
  createdAt: timestamp,
});
const teamRow = z.object({
  id: z.string(),
  organizationId: z.string(),
  name: z.string(),
  createdAt: timestamp,
  updatedAt: timestamp.nullable(),
  memberCount: z.number(),
});
const snapshot = z.object({
  organizations: z.array(organizationRow),
  members: z.array(memberRow),
  invitations: z.array(invitationRow),
  teams: z.array(teamRow),
  teamMembers: z.array(
    z.object({
      id: z.string(),
      teamId: z.string(),
      userId: z.string(),
      createdAt: timestamp,
    }),
  ),
  sessions: z.array(
    z.object({
      token: z.string(),
      userId: z.string(),
      activeOrganizationId: nullable,
      activeTeamId: nullable,
    }),
  ),
});
const userRow = z.object({
  user: z.object({ id: z.string(), name: z.string(), email: z.string(), image: nullable }),
});
type Rows = z.output<typeof snapshot>;
type Context = Pick<ScenarioContext, "baseURL">;
type Fetch = ReturnType<ScenarioContext["actor"]>["fetch"];
type Model = Parameters<typeof assertExactJsonModelPayload>[2];
export type PinnedOrganizationProof = "lifecycle" | "metadata" | "duplicate-invite";
type ExpectedResponse = { status: number; body: Model };

async function rows(ctx: Context) {
  const response = await fetch(new URL("/__test/organization-invitation-stage/state", ctx.baseURL));
  expect(response.status).toBe(200);
  return snapshot.parse((await response.json()).snapshot);
}

async function principal(ctx: Context, userId: string) {
  const query = new URLSearchParams({ userId, includeProfile: "true" });
  const response = await fetch(new URL(`/__test/user-state?${query}`, ctx.baseURL));
  expect(response.status).toBe(200);
  return userRow.parse(await response.json()).user;
}

function one<T>(values: T[], description: string) {
  expect(values, description).toHaveLength(1);
  return values[0]!;
}

function byId<T extends { id: string }>(values: T[], id: unknown) {
  return one(
    values.filter((row) => row.id === id),
    `committed row for ${String(id)}`,
  );
}

function writtenOrganization({ metadata, ...organization }: z.output<typeof organizationRow>) {
  return metadata === null
    ? organization
    : { ...organization, metadata: z.json().parse(JSON.parse(metadata)) };
}

function createdOrganization(state: Rows, slug: string) {
  const organization = one(
    state.organizations.filter((row) => row.slug === slug),
    `organization ${slug}`,
  );
  const member = one(
    state.members.filter((row) => row.organizationId === organization.id),
    "initial member",
  );
  return { ...writtenOrganization(organization), members: [member] };
}

function invitation({ teamId, ...row }: z.output<typeof invitationRow>, teams: boolean) {
  return teams ? { ...row, teamId } : row;
}

function team({ memberCount: _, ...row }: z.output<typeof teamRow>) {
  return row;
}

async function assertModel(response: Response, expected: Model) {
  assertExactJsonModelPayload(response, await response.clone().json(), expected);
}

function pinnedRejection(name: keyof typeof ORGANIZATION_ERROR_CODES): ExpectedResponse {
  const { code, message } = ORGANIZATION_ERROR_CODES[name];
  return { status: 400, body: { code, message } };
}

async function pinnedInviteRejection(
  ctx: Context,
  body: Record<string, unknown>,
): Promise<ExpectedResponse | undefined> {
  if (typeof body.email !== "string" || typeof body.organizationId !== "string") return;
  const email = body.email.toLowerCase();
  const state = await rows(ctx);
  const invitations = state.invitations.filter(
    (row) => row.organizationId === body.organizationId && row.email === email,
  );
  if (invitations.some((row) => row.status === "accepted")) {
    const members = state.members.filter((row) => row.organizationId === body.organizationId);
    for (const { userId } of members) {
      if ((await principal(ctx, userId)).email.toLowerCase() === email) {
        return pinnedRejection("USER_IS_ALREADY_A_MEMBER_OF_THIS_ORGANIZATION");
      }
    }
  }
  if (!body.resend && invitations.some((row) => row.status === "pending")) {
    return pinnedRejection("USER_IS_ALREADY_INVITED_TO_THIS_ORGANIZATION");
  }
}

async function pinnedWriteExpectation(
  ctx: Context,
  operation: string,
  body: Record<string, unknown>,
  headers: Headers,
): Promise<ExpectedResponse | undefined> {
  switch (operation) {
    case "check-slug":
      return (await rows(ctx)).organizations.some((row) => row.slug === body.slug)
        ? pinnedRejection("ORGANIZATION_SLUG_ALREADY_TAKEN")
        : { status: 200, body: { status: true } };
    case "create":
    case "update": {
      const update = operation === "update";
      const fields = update ? z.record(z.string(), z.unknown()).parse(body.data) : body;
      const missing = fields.name === "" ? "name" : fields.slug === "" ? "slug" : undefined;
      if (missing) {
        return {
          status: 400,
          body: {
            code: "VALIDATION_ERROR",
            message: `[body.${update ? "data." : ""}${missing}] Too small: expected string to have >=1 characters`,
          },
        };
      }
      if (
        update &&
        typeof fields.slug === "string" &&
        (await rows(ctx)).organizations.some(
          (row) => row.slug === fields.slug && row.id !== body.organizationId,
        )
      ) {
        return pinnedRejection("ORGANIZATION_SLUG_ALREADY_TAKEN");
      }
      return;
    }
    case "delete": {
      const state = await rows(ctx);
      const signed = parseCookies(headers.get("cookie") ?? "").get("better-auth.session_token");
      const session =
        signed &&
        state.sessions.find(({ token }) => decodeURIComponent(signed).startsWith(`${token}.`));
      if (
        session &&
        !state.members.some(
          (row) => row.userId === session.userId && row.organizationId === body.organizationId,
        )
      ) {
        return pinnedRejection("USER_IS_NOT_A_MEMBER_OF_THE_ORGANIZATION");
      }
      return;
    }
    case "has-permission":
      return { status: 200, body: { error: null, success: true } };
  }
}

/** Expected rejections and permission results for the pinned organization workflows. */
export function pinnedOrganizationResponseFetch(
  ctx: Context,
  send: Fetch,
  proof: PinnedOrganizationProof | undefined,
): Fetch {
  if (!proof) return send;
  return async (input, init) => {
    const url = new URL(input instanceof Request ? input.url : input, ctx.baseURL);
    const operation = /\/api\/auth\/organization\/([^/]+)$/.exec(url.pathname)?.[1];
    if (!operation) return send(input, init);
    let expected: ExpectedResponse | undefined;
    if (proof === "metadata") {
      if (
        operation === "get-organization" &&
        url.searchParams.get("organizationId") === "non-existent-org-id"
      ) {
        expected = pinnedRejection("ORGANIZATION_NOT_FOUND");
      }
    } else if ((init?.method ?? (input instanceof Request && input.method)) === "POST") {
      const body = z
        .record(z.string(), z.unknown())
        .parse(
          typeof init?.body === "string"
            ? JSON.parse(init.body)
            : input instanceof Request
              ? await input.clone().json()
              : {},
        );
      if (operation === "invite-member") {
        expected = await pinnedInviteRejection(ctx, body);
      } else if (proof === "lifecycle") {
        const headers = new Headers(
          init?.headers ?? (input instanceof Request ? input.headers : undefined),
        );
        expected = await pinnedWriteExpectation(ctx, operation, body, headers);
      }
    }
    const response = await send(input, init);
    if (expected) {
      expect(response.status).toBe(expected.status);
      await assertModel(response, expected.body);
    }
    return response;
  };
}

export function exactOrganizationCreate(ctx: Context, slug: string) {
  return {
    hookOptions: { cloneResponse: false },
    async onResponse({ response }: { response: Response }) {
      expect(response.status).toBe(200);
      await assertModel(response, createdOrganization(await rows(ctx), slug));
    },
  };
}

const readOperations = new Set([
  "get-active-member",
  "get-active-member-role",
  "get-full-organization",
  "get-invitation",
  "get-organization",
  "list",
  "list-invitations",
  "list-team-members",
  "list-user-invitations",
  "list-user-teams",
]);
const beforeWrite = new Set(["accept-invitation", "delete", "leave"]);
const afterWrite = new Set([
  "add-team-member",
  "create",
  "create-team",
  "invite-member",
  "set-active",
  "set-active-team",
  "update",
  "update-member-role",
  "update-team",
]);

/** Use committed fixture rows and request selectors as the response model. */
export function organizationResponseFetch(
  ctx: Context,
  send: Fetch,
  { teams, userId }: { teams: boolean; userId?: () => string | undefined },
): Fetch {
  return async (input, init) => {
    const url = new URL(input instanceof Request ? input.url : input, ctx.baseURL);
    const operation = /\/api\/auth\/organization\/([^/]+)$/.exec(url.pathname)?.[1];
    if (
      !operation ||
      (!readOperations.has(operation) && !beforeWrite.has(operation) && !afterWrite.has(operation))
    ) {
      return send(input, init);
    }

    const read = readOperations.has(operation);
    const before = read || beforeWrite.has(operation) ? await rows(ctx) : undefined;
    const response = await send(input, init);
    if (response.status !== 200) return response;

    const body = read
      ? {}
      : z
          .record(z.string(), z.unknown())
          .parse(
            typeof init?.body === "string"
              ? JSON.parse(init.body)
              : input instanceof Request
                ? await input.clone().json()
                : {},
          );
    const state =
      read || operation === "delete" || operation === "leave" ? before! : await rows(ctx);
    const query = url.searchParams;
    const headers = new Headers(
      init?.headers ?? (input instanceof Request ? input.headers : undefined),
    );
    const cookie = parseCookies(headers.get("cookie") ?? "").get("better-auth.session_token");
    const signedToken = cookie ? decodeURIComponent(cookie) : undefined;
    const actorUserId = userId?.();
    const [session, ...otherSessions] = state.sessions.filter((session) =>
      signedToken
        ? signedToken.startsWith(`${session.token}.`)
        : !actorUserId || session.userId === actorUserId,
    );
    const matchedSession = otherSessions.length === 0 ? session : undefined;
    const actorId = matchedSession?.userId ?? actorUserId;
    const id =
      body.organizationId || query.get("organizationId") || matchedSession?.activeOrganizationId;
    const slug =
      operation === "set-active" && body.organizationId
        ? undefined
        : body.organizationSlug || query.get("organizationSlug");
    const org = slug
      ? state.organizations.find((row) => row.slug === slug)
      : state.organizations.find((row) => row.id === id);
    const orgId = org?.id ?? id;
    const membership = state.members.find(
      (member) => member.userId === actorId && member.organizationId === orgId,
    );
    const visibleInvitations = () =>
      state.invitations
        .filter((row) => row.organizationId === orgId)
        .map((row) => invitation(row, teams));
    const teamId =
      typeof body.teamId === "string"
        ? body.teamId
        : (query.get("teamId") ?? matchedSession?.activeTeamId);
    let expected: Model;
    switch (operation) {
      case "create":
        expected = createdOrganization(state, z.string().parse(body.slug));
        break;
      case "invite-member": {
        const email = z.string().parse(body.email).toLowerCase();
        const row = one(
          state.invitations.filter(
            (row) =>
              row.email === email &&
              row.status === "pending" &&
              (!orgId || row.organizationId === orgId),
          ),
          `pending invitation for ${email}`,
        );
        expected = invitation(row, teams);
        break;
      }
      case "accept-invitation": {
        const accepted = byId(state.invitations, body.invitationId);
        const previous = new Set(before!.members.map((member) => member.id));
        const added = one(
          state.members.filter(
            (member) =>
              member.organizationId === accepted.organizationId && !previous.has(member.id),
          ),
          "accepted member",
        );
        expected = { invitation: invitation(accepted, teams), member: added };
        break;
      }
      case "get-full-organization": {
        if (!org) {
          expected = null;
          break;
        }
        const membersLimit = Number(query.get("membersLimit")) || 100;
        const members = await Promise.all(
          state.members
            .filter((row) => row.organizationId === orgId)
            .slice(0, membersLimit)
            .map(async (row) => ({ ...row, user: await principal(ctx, row.userId) })),
        );
        // These ordinary fixtures use the built-in owner/admin/member roles.
        const roles = membership?.role.split(",") ?? [];
        const invitations = roles.includes("owner")
          ? visibleInvitations()
          : roles.includes("admin")
            ? visibleInvitations().filter((row) => !row.role?.split(",").includes("owner"))
            : [];
        expected = {
          ...org,
          members,
          invitations,
          ...(teams && { teams: state.teams.filter((row) => row.organizationId === orgId) }),
        };
        break;
      }
      case "get-organization":
      case "set-active":
        expected = body.organizationId === null ? null : (org ?? null);
        break;
      case "list":
        expected = state.members
          .filter((row) => row.userId === actorId)
          .map((row) => byId(state.organizations, row.organizationId));
        break;
      case "update":
        expected = writtenOrganization(byId(state.organizations, orgId));
        break;
      case "delete":
        expected = byId(state.organizations, orgId);
        break;
      case "leave": {
        const member = one(
          state.members.filter((row) => row.organizationId === orgId && row.userId === actorId),
          "departing member",
        );
        expected = { ...member, user: await principal(ctx, member.userId) };
        break;
      }
      case "get-active-member": {
        const member = one(membership ? [membership] : [], "active member");
        expected = { ...member, user: await principal(ctx, member.userId) };
        break;
      }
      case "get-active-member-role": {
        const target = query.get("userId") || actorId;
        expected = {
          role: one(
            state.members.filter((row) => row.organizationId === orgId && row.userId === target),
            "active member role",
          ).role,
        };
        break;
      }
      case "update-member-role":
        expected = byId(state.members, body.memberId);
        break;
      case "get-invitation": {
        const row = byId(state.invitations, query.get("id"));
        const parent = byId(state.organizations, row.organizationId);
        expected = {
          ...invitation(row, teams),
          organizationName: parent.name,
          organizationSlug: parent.slug,
          inviterEmail: (await principal(ctx, row.inviterId)).email,
        };
        break;
      }
      case "list-invitations":
        expected = membership?.role.split(",").includes("owner")
          ? visibleInvitations()
          : visibleInvitations().filter((row) => !row.role?.split(",").includes("owner"));
        break;
      case "list-user-invitations": {
        const { email } = await principal(ctx, z.string().parse(actorId));
        expected = state.invitations
          .filter((row) => row.email === email.toLowerCase() && row.status === "pending")
          .map((row) => ({
            ...invitation(row, teams),
            organizationName: byId(state.organizations, row.organizationId).name,
          }));
        break;
      }
      case "create-team":
        expected = team(
          one(
            state.teams.filter((row) => row.organizationId === orgId && row.name === body.name),
            "created team",
          ),
        );
        break;
      case "update-team":
        expected = team(byId(state.teams, teamId));
        break;
      case "set-active-team":
        expected = body.teamId === null || !teamId ? null : team(byId(state.teams, teamId));
        break;
      case "add-team-member":
        expected = one(
          state.teamMembers.filter((row) => row.teamId === teamId && row.userId === body.userId),
          "team member",
        );
        break;
      case "list-team-members":
        expected = state.teamMembers.filter((row) => row.teamId === teamId);
        break;
      case "list-user-teams": {
        const target = query.get("userId") || actorId;
        const memberships = new Set(
          state.members.filter((row) => row.userId === target).map((row) => row.organizationId),
        );
        expected = state.teamMembers
          .filter((row) => row.userId === target)
          .map((row) => byId(state.teams, row.teamId))
          .filter((row) =>
            query.get("organizationId") || target !== actorId
              ? row.organizationId === orgId
              : memberships.has(row.organizationId),
          )
          .map(team);
        break;
      }
      default:
        throw new Error(`Missing response model for organization operation ${operation}`);
    }
    await assertModel(response, expected);
    return response;
  };
}
