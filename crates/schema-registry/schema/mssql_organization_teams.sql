-- Generated from Better Auth 1.7.29 by mssql-schema-assets.mjs.

alter table "session" add "activeTeamId" varchar(8000);

alter table "invitation" add "teamId" varchar(255);

create table "team" ("id" varchar(36) not null primary key, "name" varchar(8000) not null, "memberCount" integer not null, "organizationId" varchar(36) not null references "organization" ("id") on delete cascade, "createdAt" datetime2(3) not null, "updatedAt" datetime2(3));

create table "teamMember" ("id" varchar(36) not null primary key, "teamId" varchar(36) not null references "team" ("id") on delete cascade, "userId" varchar(36) not null references "user" ("id") on delete cascade, "membershipKey" varchar(255) unique, "createdAt" datetime2(3));

create index "team_organizationId_idx" on "team" ("organizationId");

create index "teamMember_teamId_idx" on "teamMember" ("teamId");

create index "teamMember_userId_idx" on "teamMember" ("userId");

alter table "team" add "memberCount" integer default 0 not null;

alter table "teamMember" add "membershipKey" varchar(255);

create unique index "teamMember_membershipKey_uidx" on "teamMember" ("membershipKey") where "membershipKey" is not null;
