-- Generated from Better Auth 1.7.29 by mssql-schema-assets.mjs.

alter table "user" add "twoFactorEnabled" smallint default 0;

create table "twoFactor" ("id" integer identity not null primary key, "secret" varchar(8000) not null, "backupCodes" varchar(8000) not null, "userId" integer not null references "user" ("id") on delete cascade, "verified" smallint, "failedVerificationCount" integer, "lockedUntil" datetime2(3));

create index "twoFactor_secret_idx" on "twoFactor" ("secret");

create index "twoFactor_userId_idx" on "twoFactor" ("userId");
