-- Generated from Better Auth 1.7.29 by mssql-schema-assets.mjs.

create table "apikey" ("id" integer identity not null primary key, "configId" varchar(8000) not null, "name" varchar(8000), "start" varchar(8000), "referenceId" varchar(8000) not null, "prefix" varchar(8000), "key" varchar(8000) not null, "refillInterval" integer, "refillAmount" integer, "lastRefillAt" datetime2(3), "enabled" smallint, "rateLimitEnabled" smallint, "rateLimitTimeWindow" integer, "rateLimitMax" integer, "requestCount" integer, "remaining" integer, "lastRequest" datetime2(3), "expiresAt" datetime2(3), "createdAt" datetime2(3) not null, "updatedAt" datetime2(3) not null, "permissions" varchar(8000), "metadata" varchar(8000));

create index "apikey_configId_idx" on "apikey" ("configId");

create index "apikey_referenceId_idx" on "apikey" ("referenceId");

create index "apikey_key_idx" on "apikey" ("key");
