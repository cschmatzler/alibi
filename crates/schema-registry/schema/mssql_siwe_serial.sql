-- Generated from Better Auth 1.7.29 by mssql-schema-assets.mjs.

create table "walletAddress" ("id" integer identity not null primary key, "userId" integer not null references "user" ("id") on delete cascade, "address" varchar(8000) not null, "chainId" integer not null, "isPrimary" smallint not null, "createdAt" datetime2(3) not null);

create index "walletAddress_userId_idx" on "walletAddress" ("userId");
