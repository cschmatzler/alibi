-- Generated from Better Auth 1.7.29 by mssql-schema-assets.mjs.

alter table "session" add "activeOrganizationId" varchar(8000);

create table "organization" ("id" varchar(36) not null primary key, "name" varchar(255) not null, "slug" varchar(255) not null unique, "logo" varchar(8000), "createdAt" datetime2(3) not null, "metadata" varchar(8000));

create table "member" ("id" varchar(36) not null primary key, "organizationId" varchar(36) not null references "organization" ("id") on delete cascade, "userId" varchar(36) not null references "user" ("id") on delete cascade, "role" varchar(255) not null, "createdAt" datetime2(3) not null);

create table "invitation" ("id" varchar(36) not null primary key, "organizationId" varchar(36) not null references "organization" ("id") on delete cascade, "email" varchar(255) not null, "role" varchar(255), "status" varchar(255) not null, "expiresAt" datetime2(3) not null, "createdAt" datetime2(3) default CURRENT_TIMESTAMP not null, "inviterId" varchar(36) not null references "user" ("id") on delete cascade);

create index "member_organizationId_idx" on "member" ("organizationId");

create index "member_userId_idx" on "member" ("userId");

create index "invitation_organizationId_idx" on "invitation" ("organizationId");

create index "invitation_email_idx" on "invitation" ("email");

alter table "invitation" add "createdAt" datetime2(3) default CURRENT_TIMESTAMP not null;
