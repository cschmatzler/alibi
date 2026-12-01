-- Generated from Better Auth 1.7.29 by mssql-schema-assets.mjs.

create table "deviceCode" ("id" integer identity not null primary key, "deviceCode" varchar(255) not null, "userCode" varchar(255) not null, "userId" varchar(8000), "expiresAt" datetime2(3) not null, "status" varchar(8000) not null, "lastPolledAt" datetime2(3), "pollingInterval" integer, "clientId" varchar(8000), "scope" varchar(8000));

create unique index "deviceCode_deviceCode_uidx" on "deviceCode" ("deviceCode");

create unique index "deviceCode_userCode_uidx" on "deviceCode" ("userCode");
