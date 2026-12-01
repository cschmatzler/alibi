-- Generated from Better Auth 1.7.29 by mssql-schema-assets.mjs.

create table "scimManagedConnection" ("id" integer identity not null primary key, "creationRequestId" varchar(255) not null unique, "connectionId" varchar(255) not null unique, "provisioningDomainId" varchar(8000) not null, "status" varchar(8000) not null, "revision" integer not null, "createdAt" datetime2(3) not null, "createdBy" varchar(8000) not null, "decommissionStartedAt" datetime2(3), "decommissionStartedBy" varchar(8000), "decommissionedAt" datetime2(3), "decommissionedBy" varchar(8000));

create table "scimManagedCredential" ("id" integer identity not null primary key, "connectionRecordId" integer not null references "scimManagedConnection" ("id") on delete cascade, "credentialId" varchar(255) not null unique, "tokenDigest" varchar(8000) not null, "hashVersion" varchar(8000) not null, "activeSlotKey" varchar(255) not null unique, "status" varchar(8000) not null, "serializedScopes" varchar(8000) not null, "expiresAt" datetime2(3) not null, "createdAt" datetime2(3) not null, "createdBy" varchar(8000) not null, "lastUsedAt" datetime2(3), "revokedAt" datetime2(3), "revokedBy" varchar(8000), "decommissionedAt" datetime2(3));

create table "scimManagedConnectionEvent" ("id" integer identity not null primary key, "connectionRecordId" integer not null references "scimManagedConnection" ("id") on delete cascade, "eventKey" varchar(255) not null unique, "sequence" integer not null, "type" varchar(8000) not null, "actorId" varchar(8000) not null, "credentialId" varchar(8000), "createdAt" datetime2(3) not null);

create index "scimManagedConnection_provisioningDomainId_idx" on "scimManagedConnection" ("provisioningDomainId");

create index "scimManagedCredential_connectionRecordId_idx" on "scimManagedCredential" ("connectionRecordId");

create index "scimManagedConnectionEvent_connectionRecordId_idx" on "scimManagedConnectionEvent" ("connectionRecordId");
