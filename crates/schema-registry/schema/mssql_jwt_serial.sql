-- Generated from Better Auth 1.7.29 by mssql-schema-assets.mjs.

create table "jwks" ("id" integer identity not null primary key, "publicKey" varchar(8000) not null, "privateKey" varchar(8000) not null, "createdAt" datetime2(3) not null, "expiresAt" datetime2(3), "alg" varchar(8000), "crv" varchar(8000));
