-- Generated from Better Auth 1.7.29 by mssql-schema-assets.mjs.

create table "organizationRole" ("id" integer identity not null primary key, "organizationId" integer not null references "organization" ("id") on delete cascade, "role" varchar(8000) not null, "permission" varchar(8000) not null, "createdAt" datetime2(3) default CURRENT_TIMESTAMP not null, "updatedAt" datetime2(3));

create index "organizationRole_organizationId_idx" on "organizationRole" ("organizationId");

create index "organizationRole_role_idx" on "organizationRole" ("role");
