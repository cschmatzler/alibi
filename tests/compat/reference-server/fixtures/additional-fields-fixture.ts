import { runWithTransaction, tryGetCurrentAuthEndpointContext } from "@better-auth/core/context";
import { memoryAdapter } from "@better-auth/memory-adapter";
import { type BetterAuthOptions, betterAuth } from "better-auth";
import { APIError, createAuthMiddleware } from "better-auth/api";
import { getMigrations } from "better-auth/db/migration";
import { magicLink, openAPI } from "better-auth/plugins";

import { createDatabase } from "../sqlite.ts";

const verificationFields = {
  label: {
    type: "string",
    required: false,
    fieldName: "label_cell",
    defaultValue: "initial",
    transform: {
      input: (value: unknown) => `${String(value)}:bound`,
      output: (stored: unknown) => {
        if (stored === "reject") {
          throw new Error("verification field projection rejected");
        }
        return { stored };
      },
    },
  },
  rotated: { type: "string", required: false, onUpdate: () => "renewed" },
  payload: {
    type: "json",
    required: false,
    transform: { output: (stored: unknown) => ({ stored }) },
  },
  labels: { type: "string[]", required: false },
  flag: {
    type: "boolean",
    required: false,
    transform: { output: (stored: unknown) => ({ stored }) },
  },
} satisfies NonNullable<BetterAuthOptions["verification"]>["additionalFields"];

/** Real application entities isolated from other profiles' physical schemas. */
export async function additionalFieldsFixture(base: BetterAuthOptions) {
  const profiles = new Map<string, ReturnType<typeof betterAuth>>();
  const mapperReceipts: unknown[] = [];
  const applications = new Map<
    string,
    {
      database: Database;
      events: Record<string, unknown>[];
      releasePending: () => Promise<void>;
      resetCollection: () => void;
    }
  >();

  for (const mode of [
    "normal",
    "output",
    "policy",
    "async-validation",
    "cached",
    "plugin",
    "provider",
    "issuer",
    "verification",
  ] as const) {
    const transformed =
      mode === "output" || mode === "cached" || mode === "provider" || mode === "issuer";
    const database = createDatabase(":memory:");
    const events: Record<string, unknown>[] = [];
    const gates = () => {
      const ready = Promise.withResolvers<void>();
      const pending = Promise.withResolvers<void>();
      const drained = Promise.withResolvers<void>();
      return { ready, pending, drained };
    };
    let collection = gates();
    const path = `/__test/profiles/${mode === "normal" ? "additional-fields" : `additional-${mode}-fields`}/api/auth`;
    const output = (entity: string, field: string) => async (value: unknown) => {
      events.push({ phase: "output", entity, field, value });
      await Promise.resolve();

      if (
        entity === "session" &&
        field === "label" &&
        (value === "collection-slow" || value === "collection-slower")
      ) {
        await new Promise((resolve) =>
          setTimeout(resolve, value === "collection-slower" ? 400 : 200),
        );
        const requestPath = tryGetCurrentAuthEndpointContext()?.path;
        events.push({
          phase: "settled",
          entity,
          field,
          value,
          requestScoped: requestPath === "/change-password",
          ...(requestPath === "/list-sessions" ? { requestPath } : {}),
        });
      }

      if (entity === "session" && field === "label" && value === "collection-coordinated-slow") {
        await collection.pending.promise;
        const requestPath = tryGetCurrentAuthEndpointContext()?.path;
        events.push({
          phase: "settled",
          entity,
          field,
          value,
          requestScoped: requestPath === "/change-password",
          requestPath,
        });
      }

      if (entity === "session" && field === "omitted" && value === "collection-coordinated-slow") {
        collection.drained.resolve();
      }

      if (entity === "session" && field === "omitted" && value === "collection-ready") {
        collection.ready.resolve();
      }

      if (entity === "session" && field === "label" && value === "collection-coordinated-reject") {
        await collection.ready.promise;
        throw new Error("application output failed");
      }

      if (field === "label" && (value === "throw" || value === "collection-reject")) {
        throw new Error("application output failed");
      }

      return field === "hidden"
        ? String(value).toUpperCase()
        : field === "omitted"
          ? undefined
          : { stored: value };
    };
    const after =
      (entity: "user" | "account" | "session", action: string) =>
      async (record: Record<string, unknown>) => {
        if (!record) {
          events.push({ phase: "after", entity, action, record: null });
          return;
        }

        const owner = entity === "user" ? record.id : record.userId;

        if (
          mode === "cached" &&
          entity === "session" &&
          action === "update" &&
          (record.label as { stored?: string })?.stored === "after-error"
        ) {
          throw new Error("application after failed");
        }

        events.push({
          phase: "after",
          entity,
          action,
          record,
          omittedPresent: Object.hasOwn(record, "omitted"),
          omittedUndefined: record.omitted === undefined,
          persisted: {
            users: database
              .prepare("SELECT COUNT(*) AS count FROM app_user WHERE id = ?")
              .get(owner)!.count,
            accounts: database
              .prepare("SELECT COUNT(*) AS count FROM app_account WHERE userId = ?")
              .get(owner)!.count,
            sessions: database
              .prepare("SELECT COUNT(*) AS count FROM app_session WHERE userId = ?")
              .get(owner)!.count,
          },
        });
      };
    const validateLabel = (value: unknown) => {
      events.push({ phase: "validation", entity: "user", field: "label", value });
      if (mode === "async-validation") {
        return Promise.resolve({ value });
      }
      return typeof value !== "string" || value === "reject"
        ? { issues: [{ message: "Label rejected" }] }
        : { value: value.trim() };
    };
    const bindLabel = async (value: unknown) => {
      events.push({ phase: "input", entity: "user", field: "label", value });
      await Promise.resolve();

      if (value === "explode") {
        throw new Error("application input failed");
      }

      return `bound:${value}`;
    };
    const fields = (entity: string) => ({
      label: {
        type: "string" as const,
        required: false,
        defaultValue:
          mode === "normal"
            ? () => {
                events.push({ phase: "default", entity, field: "label" });
                return `${entity}-initial`;
              }
            : `${entity}-initial`,
        ...(mode === "normal" ? { required: true } : {}),
        ...(mode === "cached" && entity === "session"
          ? {
              onUpdate: () => {
                events.push({ phase: "on-update", entity, field: "label" });
                return "session-updated";
              },
            }
          : {}),
        ...(entity === "user" ? { fieldName: "user_label" } : {}),
        ...(transformed
          ? {
              validator: {
                output: {
                  "~standard": {
                    version: 1 as const,
                    vendor: "application",
                    validate: (value: unknown) => {
                      events.push({ phase: "output-validation", entity, field: "label", value });
                      throw new Error("Output validation must remain metadata");
                    },
                  },
                },
              },
              transform: { output: output(entity, "label") },
            }
          : mode === "plugin"
            ? {
                transform: {
                  output: async (value: unknown) => {
                    events.push({ phase: "configured-output", entity, field: "label", value });
                    return { configured: value };
                  },
                },
              }
            : {}),
      },
      hidden: {
        type: "string" as const,
        required: false,
        returned: false,
        defaultValue: `${entity}-secret`,
        ...(transformed ? { transform: { output: output(entity, "hidden") } } : {}),
      },
      omitted: {
        type: "string" as const,
        required: false,
        ...(transformed
          ? { defaultValue: "drop", transform: { output: output(entity, "omitted") } }
          : {}),
      },
      ...(mode === "provider" && entity === "user"
        ? {
            hidden: {
              type: "string" as const,
              required: false,
              returned: false,
              input: false,
              defaultValue: "user-secret",
              transform: { output: output(entity, "hidden") },
            },
          }
        : {}),
      ...(mode === "async-validation" && entity === "session"
        ? {
            label: {
              type: "string" as const,
              required: false,
              defaultValue: "session-initial",
              validator: {
                input: {
                  "~standard": {
                    version: 1 as const,
                    vendor: "application",
                    validate: (value: unknown) => {
                      events.push({
                        phase: "validation",
                        entity: "session",
                        field: "label",
                        value: typeof value === "number" && value === 0 ? 0 : value,
                        negativeZero: Object.is(value, -0),
                        infinite: typeof value === "number" && !Number.isFinite(value),
                      });
                      return Promise.resolve({ value });
                    },
                  },
                },
              },
            },
          }
        : {}),
      ...(entity === "user"
        ? {
            readonly: {
              type: "string" as const,
              required: false,
              ...(mode === "policy" ? { input: false } : {}),
              ...(transformed
                ? {
                    input: false,
                    defaultValue: "initial",
                    onUpdate: () => "updated",
                    transform: {
                      input: (value: unknown) => {
                        events.push({ phase: "input", entity, field: "readonly", value });
                        return `${value}:bound`;
                      },
                    },
                  }
                : {}),
            },
          }
        : {}),
      ...((mode === "policy" || mode === "async-validation") && entity === "user"
        ? {
            label: {
              type: "string" as const,
              required: mode === "policy",
              fieldName: "user_label",
              validator: {
                input: {
                  "~standard": {
                    version: 1 as const,
                    vendor: "application",
                    validate: validateLabel,
                  },
                },
              },
              ...(mode === "policy" ? { transform: { input: bindLabel } } : {}),
            },
            hidden: {
              type: "string" as const,
              required: false,
              returned: false,
              input: false,
              defaultValue: "user-secret",
            },
          }
        : {}),
    });
    const auth = betterAuth({
      ...base,
      database,
      basePath: path,
      plugins: [
        openAPI(),
        ...(mode === "verification"
          ? [
              {
                id: "application-verification-fields",
                schema: {
                  verification: {
                    fields: {
                      label: {
                        type: "string" as const,
                        required: false,
                        fieldName: "plugin_label_cell",
                        defaultValue: "plugin-label",
                      },
                      pluginMarker: {
                        type: "string" as const,
                        required: false,
                        fieldName: "marker_cell",
                        defaultValue: "plugin-default",
                        onUpdate: () => "plugin-updated",
                        transform: { output: (value: string) => value.toUpperCase() },
                      },
                    },
                  },
                },
              },
            ]
          : []),
        ...(mode === "issuer"
          ? [
              magicLink({
                sendMagicLink: async (delivery) => {
                  events.push({
                    phase: "delivery",
                    delivery: { ...delivery, metadata: delivery.metadata ?? null },
                    metadataPresent: delivery.metadata !== undefined,
                  });
                },
              }),
            ]
          : []),
        ...(mode === "plugin"
          ? [
              {
                id: "application-fields",
                schema: {
                  user: {
                    fields: {
                      label: {
                        type: "string" as const,
                        required: false,
                        defaultValue: "plugin-user",
                        returned: false,
                      },
                      role: {
                        type: "string" as const,
                        required: false,
                        input: false,
                        defaultValue: "plugin-role",
                        transform: {
                          output: async (value: unknown) => {
                            events.push({
                              phase: "plugin-output",
                              entity: "user",
                              field: "role",
                              value,
                            });
                            return `observed:${value}`;
                          },
                        },
                      },
                    },
                  },
                  session: {
                    fields: {
                      label: {
                        type: "string" as const,
                        required: false,
                        defaultValue: "plugin-session",
                        returned: false,
                      },
                    },
                  },
                  account: {
                    fields: {
                      label: {
                        type: "string" as const,
                        required: false,
                        defaultValue: "plugin-account",
                        returned: false,
                      },
                    },
                  },
                },
              },
            ]
          : []),
      ],
      user: {
        ...base.user,
        modelName: "app_user",
        fields: { name: "display_name" },
        additionalFields: fields("user"),
      },
      session: {
        modelName: "app_session",
        additionalFields: fields("session"),
        ...(mode === "provider" ? { cookieCache: { enabled: false, maxAge: 1.75 } } : {}),
        ...(mode === "cached"
          ? {
              cookieCache: {
                enabled: true,
                version: async (
                  session: Record<string, unknown>,
                  user: Record<string, unknown>,
                ) => {
                  events.push({
                    phase: "version",
                    user,
                    session,
                    userOmittedPresent: Object.hasOwn(user, "omitted"),
                    userOmittedUndefined: user.omitted === undefined,
                    sessionOmittedPresent: Object.hasOwn(session, "omitted"),
                    sessionOmittedUndefined: session.omitted === undefined,
                  });
                  await Promise.resolve();
                  return `fields:${(user.label as { stored: string }).stored}:${(session.label as { stored: string }).stored}`;
                },
              },
            }
          : {}),
      },
      ...(mode === "provider"
        ? {
            advanced: {
              ...base.advanced,
              cookies: {
                ...base.advanced?.cookies,
                account_data: { attributes: { maxAge: 1.75, httpOnly: false, sameSite: "strict" } },
              },
            },
          }
        : {}),
      account: {
        ...base.account,
        modelName: "app_account",
        storeAccountCookie: mode === "provider",
        additionalFields: {
          ...fields("account"),
          password: { type: "string", required: false, returned: true },
          accessToken: { type: "string", required: false, returned: true },
        },
      },
      verification: {
        modelName: "app_verification",
        ...(mode === "verification"
          ? {
              additionalFields: verificationFields,
            }
          : {}),
      },
      ...(mode === "provider"
        ? {
            socialProviders: {
              atlassian: {
                clientId: "fixture-social-client",
                clientSecret: "fixture-social-secret",
                overrideUserInfoOnSignIn: true,
                mapProfileToUser: (profile: Record<string, unknown>) => {
                  mapperReceipts.push(profile);
                  return {
                    id: "mapped-public-id-184",
                    email: profile.email as string,
                    name: `Mapped ${profile.name}`,
                    image: profile.picture as string,
                    emailVerified: true,
                    label: profile.nickname,
                    hidden: "provider-cannot-set-hidden",
                    unknown: "provider-unknown",
                  };
                },
              },
            },
          }
        : {}),
      ...(mode === "cached"
        ? {
            hooks: {
              after: createAuthMiddleware(async (ctx) => {
                const record = ctx.context.newSession;
                events.push({
                  phase: "completed",
                  path: ctx.path,
                  record: record ?? null,
                  userOmittedPresent: record ? Object.hasOwn(record.user, "omitted") : null,
                  userOmittedUndefined: record ? record.user.omitted === undefined : null,
                  sessionOmittedPresent: record ? Object.hasOwn(record.session, "omitted") : null,
                  sessionOmittedUndefined: record ? record.session.omitted === undefined : null,
                });
              }),
            },
          }
        : {}),
      ...(mode !== "normal"
        ? {
            databaseHooks: {
              user: {
                create: { after: after("user", "create") },
                update: { after: after("user", "update") },
              },
              account: {
                create: { after: after("account", "create") },
                update: { after: after("account", "update") },
              },
              session: {
                create: { after: after("session", "create") },
                update: {
                  ...(mode === "cached"
                    ? {
                        before: async (
                          data: Record<string, unknown>,
                          ctx: { context: { session?: { session: { token: string } } } } | null,
                        ) => {
                          events.push({
                            phase: "before",
                            entity: "session",
                            fields: Object.fromEntries(
                              Object.entries(data).filter(
                                ([key]) => !["updatedAt", "expiresAt"].includes(key),
                              ),
                            ),
                          });
                          const token = ctx?.context.session?.session.token;
                          const stored = database
                            .prepare("SELECT hidden FROM app_session WHERE token=?")
                            .get(token ?? "") as { hidden: string } | null;
                          const command =
                            data.hidden ??
                            (!Object.hasOwn(data, "label") ? stored?.hidden : undefined);

                          if (command === "cancel") {
                            return false;
                          }

                          if (command === "ordinary-error") {
                            throw new Error("application before failed");
                          }

                          if (command === "api-error") {
                            throw new APIError("FORBIDDEN", {
                              code: "APP_DENIED",
                              message: "Application denied",
                            });
                          }

                          if (command === "delete") {
                            database
                              .prepare("DELETE FROM app_session WHERE token=?")
                              .run(token ?? "");
                          }

                          if (command === "after-error" || command === "throw") {
                            return { data: { ...data, label: command } };
                          }

                          if (command === "mutate") {
                            return { data: { ...data, label: "hook-updated" } };
                          }

                          return { data };
                        },
                      }
                    : {}),
                  after: after("session", "update"),
                },
              },
            },
          }
        : {}),
    });
    await (await getMigrations(auth.options)).runMigrations();

    if (mode !== "plugin") {
      database.prepare("ALTER TABLE app_user ADD COLUMN role TEXT").run();
    }

    database
      .prepare(
        "ALTER TABLE app_user ADD COLUMN private_column TEXT NOT NULL DEFAULT 'physical-private'",
      )
      .run();
    profiles.set(path, auth);
    applications.set(mode, {
      database,
      events,
      releasePending: async () => {
        collection.pending.resolve();
        await collection.drained.promise;
      },
      resetCollection: () => {
        collection = gates();
      },
    });
  }

  const memoryRecords = { user: [], session: [], account: [], verification: [] };
  const verificationMemory = betterAuth({
    baseURL: base.baseURL,
    secret: base.secret,
    database: memoryAdapter(memoryRecords),
    verification: { additionalFields: verificationFields },
  });

  return {
    profiles,
    reset() {
      mapperReceipts.length = 0;
      memoryRecords.verification.length = 0;
      for (const { database, events, resetCollection } of applications.values()) {
        resetCollection();
        events.length = 0;
        for (const table of ["app_session", "app_account", "app_verification", "app_user"]) {
          database.prepare(`DELETE FROM ${table}`).run();
        }
      }
    },
    async handle(request: Request) {
      const url = new URL(request.url);

      const verificationPath = "/__test/additional-fields/verification";
      const inMemory = url.pathname === `${verificationPath}-memory`;
      if ((url.pathname === verificationPath || inMemory) && request.method === "POST") {
        const { operation, identifier, fields } = (await request.json()) as {
          operation: string;
          identifier: string;
          fields?: Record<string, unknown>;
        };
        const auth = inMemory
          ? verificationMemory
          : profiles.get("/__test/profiles/additional-verification-fields/api/auth")!;
        const context = await auth.$context;
        const adapter = context.internalAdapter;
        const create = () =>
          adapter.createVerificationValue({
            ...fields,
            id: identifier,
            identifier,
            value: "proof",
            expiresAt: new Date(Date.now() + 120_000),
          });
        switch (operation) {
          case "create":
            return Response.json(await create());
          case "reserve":
            return Response.json(
              await adapter.reserveVerificationValue({
                identifier,
                value: "proof",
                expiresAt: new Date(Date.now() + 120_000),
              }),
            );
          case "transaction-create":
            return Response.json(await runWithTransaction(context.adapter, create));
          case "transaction-rollback": {
            const rollback = new Error("fixture verification rollback");
            try {
              await runWithTransaction(context.adapter, async () => {
                await create();
                throw rollback;
              });
              throw new Error("The verification transaction did not roll back");
            } catch (error) {
              if (error !== rollback) throw error;
              return Response.json({ rolledBack: true });
            }
          }
          case "update":
            return Response.json(
              await adapter.updateVerificationByIdentifier(identifier, fields ?? {}),
            );
          case "find":
            return Response.json(await adapter.findVerificationValue(identifier));
          case "consume":
            return Response.json(await adapter.consumeVerificationValue(identifier));
          case "try-consume": {
            try {
              await adapter.consumeVerificationValue(identifier);
              return Response.json({ rejected: false });
            } catch {
              return Response.json({ rejected: true });
            }
          }
          case "replace-label": {
            const { database } = applications.get("verification")!;
            const result = database
              .prepare("UPDATE app_verification SET label_cell = ? WHERE identifier = ?")
              .run(String(fields?.label ?? ""), identifier);
            return Response.json({ rows: result.changes });
          }
          case "physical": {
            const { database } = applications.get("verification")!;
            return Response.json(
              database
                .prepare(
                  "SELECT label_cell, rotated, payload, labels, flag, marker_cell FROM app_verification WHERE identifier = ?",
                )
                .get(identifier) ?? null,
            );
          }
          default:
            return Response.json({ message: "Unknown verification operation" }, { status: 400 });
        }
      }

      const direct = url.pathname.match(/^\/__test\/additional-fields\/([^/]+)\/update-session$/);
      if (direct && request.method === "POST") {
        const mode = direct[1]!;
        const name = mode === "normal" ? "additional-fields" : `additional-${mode}-fields`;
        const profile = profiles.get(`/__test/profiles/${name}/api/auth`);
        if (!profile) {
          return Response.json({ message: "Unknown application" }, { status: 404 });
        }
        const input = (await request.json()) as {
          body: Record<string, unknown>;
          headers: Record<string, string>;
        };
        const output = await profile.api.updateSession({
          body: input.body,
          headers: new Headers(input.headers),
          query: { disableRefresh: true },
          returnHeaders: true,
        });
        return Response.json({
          result: {
            ok: true,
            value: {
              response: output.response,
              headers: {
                ...Object.fromEntries(output.headers),
                ...(output.headers.has("set-cookie")
                  ? { "set-cookie": output.headers.get("set-cookie") }
                  : {}),
              },
              cookies: output.headers.getSetCookie(),
            },
          },
        });
      }
      if (
        url.pathname !== "/__test/additional-fields/state" &&
        url.pathname !== "/__test/additional-fields/rewind-session"
      ) {
        return null;
      }

      const application = applications.get(url.searchParams.get("profile") ?? "normal");

      if (!application) {
        return Response.json({ message: "Unknown application" }, { status: 404 });
      }

      const { database, events } = application;

      if (url.pathname === "/__test/additional-fields/rewind-session") {
        const { token, expiresAt, hidden, label, omitted, releaseCollection } =
          (await request.json()) as {
            token: string;
            expiresAt: string;
            hidden?: string;
            label?: string;
            omitted?: string;
            releaseCollection?: boolean;
          };

        if (
          request.method !== "POST" ||
          typeof token !== "string" ||
          !Number.isFinite(new Date(expiresAt).getTime())
        ) {
          return Response.json({ message: "Invalid operator input" }, { status: 400 });
        }

        if (releaseCollection) {
          await application.releasePending();
        }

        database
          .prepare("UPDATE app_session SET expiresAt=? WHERE token=?")
          .run([new Date(expiresAt).toISOString(), token]);

        if (label !== undefined) {
          database.prepare("UPDATE app_session SET label=? WHERE token=?").run([label, token]);
        }

        if (omitted !== undefined) {
          database.prepare("UPDATE app_session SET omitted=? WHERE token=?").run([omitted, token]);
        }

        if (hidden !== undefined) {
          database.prepare("UPDATE app_session SET hidden=? WHERE token=?").run([hidden, token]);
        }
      }

      const rows = (table: string) =>
        database
          .prepare(`SELECT * FROM ${table}`)
          .all()
          .map((value) => {
            const row = value as Record<string, unknown>;

            for (const field of [
              "createdAt",
              "updatedAt",
              "expiresAt",
              "accessTokenExpiresAt",
              "refreshTokenExpiresAt",
            ]) {
              if (row[field] !== null && row[field] !== undefined) {
                row[field] = new Date(row[field] as string | number).toISOString();
              }
            }

            if (table === "app_user") {
              row.name = row.display_name;
              delete row.display_name;
              row.label = row.user_label;
              delete row.user_label;
              row.emailVerified = row.emailVerified === 1;
            }

            return row;
          });
      return Response.json({
        users: rows("app_user"),
        sessions: rows("app_session"),
        accounts: rows("app_account"),
        verifications: rows("app_verification"),
        events,
        ...(url.searchParams.get("profile") === "provider" ? { mapperReceipts } : {}),
      });
    },
  };
}
