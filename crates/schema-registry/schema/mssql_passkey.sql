-- Generated from Better Auth 1.7.29 by mssql-schema-assets.mjs.

create table "passkey" ("id" varchar(36) not null primary key, "name" varchar(8000), "publicKey" varchar(8000) not null, "userId" varchar(36) not null references "user" ("id") on delete cascade, "credentialID" varchar(8000) not null, "counter" integer not null, "deviceType" varchar(8000) not null, "backedUp" smallint not null, "transports" varchar(8000), "createdAt" datetime2(3), "aaguid" varchar(8000));

create index "passkey_userId_idx" on "passkey" ("userId");

create index "passkey_credentialID_idx" on "passkey" ("credentialID");
