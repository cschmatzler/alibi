import { memoryAdapter } from "@better-auth/memory-adapter";
import { scim } from "@better-auth/scim";
import { betterAuth, type BetterAuthOptions } from "better-auth";

export function scimMemoryFixture(base: BetterAuthOptions, profile: "scim-memory" | "scim-no-db") {
  const path = `/__test/profiles/${profile}/api/auth`;
  const control = `/__test/server-api/${profile}`;
  const auth = betterAuth({
    baseURL: base.baseURL,
    secret: base.secret,
    basePath: path,
    ...(profile === "scim-memory" && {
      database: memoryAdapter({
        user: [],
        account: [],
        session: [],
        verification: [],
        scimConnectionBinding: [],
        scimGroup: [],
        scimGroupMember: [],
        scimIdentityTombstone: [],
        scimManagedConnection: [],
        scimManagedConnectionEvent: [],
        scimManagedCredential: [],
        scimProjectionGrant: [],
        scimSubject: [],
        scimUser: [],
      }),
    }),
    rateLimit: { enabled: false },
    plugins: [
      scim({
        connections: [],
        managedConnections: {
          credentialHashSecret: "managed-scim-credential-hmac-secret-32-chars",
          maxActiveCredentials: 2,
        },
      }),
    ],
  });
  const commands = {
    create: auth.api.createSCIMManagedConnection,
    rotate: auth.api.rotateSCIMManagedCredential,
    revoke: auth.api.revokeSCIMManagedCredential,
    events: auth.api.listSCIMManagedConnectionEvents,
    get: auth.api.getSCIMManagedConnection,
    list: auth.api.listSCIMManagedConnections,
    decommission: auth.api.decommissionSCIMManagedConnection,
  };
  return async (request: Request, pathname: string) => {
    if (pathname.startsWith(`${path}/`)) return auth.handler(request);
    if (pathname !== control || request.method !== "POST") return undefined;
    const input = (await request.json()) as {
      operation: keyof typeof commands;
      body: Record<string, unknown>;
    };
    if (!Object.hasOwn(commands, input.operation)) return new Response(null, { status: 404 });
    if (typeof input.body.expiresAt === "string") {
      input.body.expiresAt = new Date(input.body.expiresAt);
    }
    const endpoint = commands[input.operation] as (options: {
      body: Record<string, unknown>;
      asResponse: true;
    }) => Promise<Response>;
    return endpoint({ body: input.body, asResponse: true });
  };
}
