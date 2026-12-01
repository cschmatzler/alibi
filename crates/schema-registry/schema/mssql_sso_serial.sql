-- Generated from Better Auth 1.7.29 by mssql-schema-assets.mjs.

create table "ssoProvider" ("id" integer identity not null primary key, "issuer" varchar(8000) not null, "oidcConfig" varchar(8000), "samlConfig" varchar(8000), "userId" integer not null references "user" ("id") on delete cascade, "providerId" varchar(255) not null unique, "organizationId" varchar(8000), "domain" varchar(8000) not null);
