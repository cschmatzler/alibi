import { readFile, writeFile } from "node:fs/promises";
import { apiKey } from "@better-auth/api-key";
import { oauthProvider } from "@better-auth/oauth-provider";
import { passkey } from "@better-auth/passkey";
import { scim } from "@better-auth/scim";
import { sso } from "@better-auth/sso";
import { stripe } from "@better-auth/stripe";
import { getMigrations } from "better-auth/db/migration";
import { deviceAuthorization, jwt, organization, siwe, twoFactor } from "better-auth/plugins";
import { DummyDriver, Kysely, MssqlDialect, sql as rawSql } from "kysely";

class EmptyCatalogDriver extends DummyDriver {
  async acquireConnection() {
    return {
      async executeQuery({ sql }) {
        return { rows: sql.includes("SCHEMA_NAME()") ? [{ schemaName: "dbo" }] : [] };
      },
      async *streamQuery() {},
    };
  }
}

class CompileDialect extends MssqlDialect {
  createDriver() {
    return new EmptyCatalogDriver();
  }
}

const db = new Kysely({ dialect: new CompileDialect({}) });
try {
  const { version } = JSON.parse(
    await readFile(new URL("../node_modules/better-auth/package.json", import.meta.url), "utf8"),
  );
  if (version !== "1.7.29") throw new Error(`Expected Better Auth 1.7.29, got ${version}`);
  const serial = { database: { generateId: "serial" } };
  const stripePlugin = () => stripe({
    stripeClient: {},
    stripeWebhookSecret: "whsec_schema_fixture",
    subscription: { enabled: true, plans: [] },
  });
  const organizationPlugin = (teams, roles) => organization({
    teams: { enabled: teams },
    dynamicAccessControl: { enabled: roles },
  });
  const providerPlugin = () => oauthProvider({ loginPage: "/login", consentPage: "/consent" });
  const providerTables = [
    "oauthClient", "oauthResource", "oauthClientResource", "oauthRefreshToken", "oauthAccessToken",
    "oauthConsent", "oauthClientAssertion",
  ];
  const scimPlugin = () => scim({
    connections: [],
    managedConnections: { credentialHashSecret: "scim-fixture-secret-for-schema-only" },
  });
  const scimManagedTables = [
    "scimManagedConnection", "scimManagedCredential", "scimManagedConnectionEvent",
  ];
  const scimTables = Object.keys(scimPlugin().schema).filter((name) => !scimManagedTables.includes(name));
  for (const [mode, advanced, plugin, table] of [
    ["core", undefined],
    ["core_serial", serial],
    ["jwt", undefined, jwt(), "jwks"],
    ["jwt_serial", serial, jwt(), "jwks"],
    ["passkey", undefined, passkey(), "passkey"],
    ["passkey_serial", serial, passkey(), "passkey"],
    ["device", undefined, deviceAuthorization(), "deviceCode"],
    ["device_serial", serial, deviceAuthorization(), "deviceCode"],
    ["two_factor", undefined, twoFactor(), "twoFactor"],
    ["two_factor_serial", serial, twoFactor(), "twoFactor"],
    ["siwe", undefined, siwe({ domain: "fixture.example.test" }), "walletAddress"],
    ["siwe_serial", serial, siwe({ domain: "fixture.example.test" }), "walletAddress"],
    ["stripe", undefined, stripePlugin(), "subscription"],
    ["stripe_serial", serial, stripePlugin(), "subscription"],
    ["api_key", undefined, apiKey(), "apikey"],
    ["api_key_serial", serial, apiKey(), "apikey"],
    ["sso", undefined, sso(), "ssoProvider"],
    ["sso_serial", serial, sso(), "ssoProvider"],
    ["oauth_provider", undefined, providerPlugin(), providerTables],
    ["oauth_provider_serial", serial, providerPlugin(), providerTables],
    ["scim", undefined, scimPlugin(), scimTables],
    ["scim_serial", serial, scimPlugin(), scimTables],
    ["scim_managed", undefined, scimPlugin(), scimManagedTables],
    ["scim_managed_serial", serial, scimPlugin(), scimManagedTables],
    ["organization", undefined, organizationPlugin(false, false), ["organization", "member", "invitation"]],
    ["organization_serial", serial, organizationPlugin(false, false), ["organization", "member", "invitation"]],
    ["organization_teams", undefined, organizationPlugin(true, false), ["team", "teamMember"]],
    ["organization_teams_serial", serial, organizationPlugin(true, false), ["team", "teamMember"]],
    ["organization_roles", undefined, organizationPlugin(false, true), ["organizationRole"]],
    ["organization_roles_serial", serial, organizationPlugin(false, true), ["organizationRole"]],
  ]) {
    const migration = await getMigrations({
      logger: { disabled: true },
      database: { type: "mssql", db },
      advanced,
      plugins: plugin ? [plugin] : [],
    });
    const compiled = await migration.compileMigrations();
    const statements = compiled.split(";").map((statement) => statement.trim());
    const tables = table ? [].concat(table) : [];
    let sql = table ? statements
      .filter((statement) => tables.some((name) => statement.startsWith(`create table "${name}" (`)
        || /^create (?:unique )?index /i.test(statement) && statement.includes(` on "${name}" (`)))
      .map((statement) => `${statement};`).join("\n\n") : compiled;
    if (!sql) throw new Error(`Missing SQL Server schema for ${mode}`);
    if (mode.startsWith("oauth_provider")) {
      sql = sql.split("\n\n").map((statement) => {
        if (statement.startsWith('create table "oauthClientAssertion" ')) {
          // A caller-supplied digest must fit and remain unique in every ID mode.
          return statement.replace(/"id" (?:integer identity|varchar\(36\))/, '"id" varchar(255)');
        }
        if (statement.startsWith('create table "oauthClient" ')) {
          // The runtime migration installs the user delete trigger and resolves cascade paths.
          return statement.replace(/(references "user" \("id"\)) on delete cascade/, "$1");
        }
        if (/^create table "oauth(?:AccessToken|RefreshToken|Consent)" /.test(statement)) {
          // Install the base foreign keys before reconciling delete actions across existing tables.
          const base = statement.replace('"clientId" varchar(36)', '"clientId" varchar(255)')
            .replace(/(references "user" \("id"\)) on delete cascade/, "$1")
            .replace(/(references "session" \("id"\)) on delete set null/, "$1")
            .replace(/(references "oauthRefreshToken" \("id"\)) on delete cascade/, "$1");
          return statement.startsWith('create table "oauthAccessToken" ')
            ? base.replace(/(references "oauthClient" \("clientId"\)) on delete cascade/, "$1")
            : base;
        }
        return statement;
      }).join("\n\n");
    }
    if (mode === "scim" || mode === "scim_serial") {
      sql = sql.split("\n\n").map((statement) => {
        if (/^create table "scim(?:Group|User)" /.test(statement)) {
          // A missing externalId is common. An inline SQL Server UNIQUE
          // constraint would allow only one NULL for the entire table.
          return statement.replace('"externalIdKey" varchar(255) unique', '"externalIdKey" varchar(255)');
        }
        if (statement.startsWith('create table "scimProjectionGrant" ')) {
          // The scimUser relation already cascades from user.
          return statement.replace('references "user" ("id") on delete cascade', 'references "user" ("id")');
        }
        return statement;
      }).join("\n\n");
      for (const table of ["scimUser", "scimGroup"]) {
        const index = db.schema.createIndex(`${table}_externalIdKey_uidx`)
          .on(table).column("externalIdKey").unique().where("externalIdKey", "is not", null).compile().sql;
        sql += `\n\n${index};`;
      }
    }
    if (table === "twoFactor") {
      const userFlag = db.schema.alterTable("user")
        .addColumn("twoFactorEnabled", "smallint", (column) => column.defaultTo(0))
        .compile().sql;
      sql = `${userFlag};\n\n${sql}`;
    }
    if (table === "subscription") {
      const customer = db.schema.alterTable("user").addColumn("stripeCustomerId", "varchar(8000)").compile().sql;
      sql = `${customer};\n\n${sql}`;
    }
    if (mode === "organization" || mode === "organization_serial") {
      const active = db.schema.alterTable("session")
        .addColumn("activeOrganizationId", "varchar(8000)").compile().sql;
      const created = db.schema.alterTable("invitation")
        .addColumn("createdAt", rawSql`datetime2(3)`, (column) =>
          column.defaultTo(rawSql`CURRENT_TIMESTAMP`).notNull()).compile().sql;
      sql = `${active};\n\n${sql}\n\n${created};`;
    }
    if (mode.startsWith("organization_teams")) {
      const active = db.schema.alterTable("session")
        .addColumn("activeTeamId", "varchar(8000)").compile().sql;
      const invitation = db.schema.alterTable("invitation")
        .addColumn("teamId", "varchar(255)").compile().sql;
      const count = db.schema.alterTable("team")
        .addColumn("memberCount", "integer", (column) => column.defaultTo(0).notNull()).compile().sql;
      const key = db.schema.alterTable("teamMember")
        .addColumn("membershipKey", "varchar(255)").compile().sql;
      const uniqueKey = db.schema.createIndex("teamMember_membershipKey_uidx")
        .on("teamMember").column("membershipKey").unique().where("membershipKey", "is not", null).compile().sql;
      sql = `${active};\n\n${invitation};\n\n${sql}\n\n${count};\n\n${key};\n\n${uniqueKey};`;
    }
    if (mode === "sso") {
      const domainVerified = db.schema.alterTable("ssoProvider")
        .addColumn("domainVerified", "smallint").compile().sql;
      await writeFile(
        new URL("../../../../crates/schema-registry/schema/mssql_sso_domain_verification.sql", import.meta.url),
        `-- Generated from Better Auth ${version} by mssql-schema-assets.mjs.\n\n${domainVerified};\n`,
      );
    }
    await writeFile(
      new URL(`../../../../crates/schema-registry/schema/mssql_${mode}.sql`, import.meta.url),
      `-- Generated from Better Auth ${version} by mssql-schema-assets.mjs.\n\n${sql}\n`,
    );
  }
} finally {
  await db.destroy();
}
