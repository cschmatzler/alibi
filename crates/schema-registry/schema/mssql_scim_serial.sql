-- Generated from Better Auth 1.7.29 by mssql-schema-assets.mjs.

create table "scimConnectionBinding" ("id" integer identity not null primary key, "connectionId" varchar(8000) not null, "connectionKey" varchar(255) not null unique, "provisioningDomainId" varchar(8000) not null, "createdAt" datetime2(3) not null, "decommissionedAt" datetime2(3), "decommissionStatus" varchar(8000) not null, "decommissionCursorUserId" varchar(8000), "decommissionReconciledUserCount" integer not null, "decommissionBatchCount" integer not null, "decommissionRevision" integer not null, "decommissionCompletedAt" datetime2(3), "decommissionLeaseId" varchar(8000), "decommissionLeaseExpiresAt" datetime2(3));

create table "scimIdentityTombstone" ("id" integer identity not null primary key, "connectionId" varchar(8000) not null, "provisioningDomainId" varchar(8000) not null, "externalId" varchar(8000) not null, "externalIdKey" varchar(255) not null unique, "userId" integer not null references "user" ("id") on delete cascade, "profile" varchar(8000) not null, "deletedAt" datetime2(3) not null);

create table "scimSubject" ("id" integer identity not null primary key, "userId" integer not null unique references "user" ("id") on delete cascade, "profileSourceId" varchar(8000), "revision" integer not null, "createdAt" datetime2(3) not null, "updatedAt" datetime2(3) not null);

create table "scimUser" ("id" integer identity not null primary key, "connectionId" varchar(8000) not null, "provisioningDomainId" varchar(8000) not null, "userId" integer not null references "user" ("id") on delete cascade, "connectionUserKey" varchar(255) not null unique, "userName" varchar(8000) not null, "userNameKey" varchar(255) not null unique, "primaryEmail" varchar(8000) not null, "workEmailValueIndex" varchar(8000) not null, "emailValueIndex" varchar(8000) not null, "displayName" varchar(8000) not null, "formattedName" varchar(8000) not null, "givenName" varchar(8000), "familyName" varchar(8000), "serializedEmails" varchar(8000) not null, "serializedAttributes" varchar(8000), "externalId" varchar(8000), "externalIdKey" varchar(255), "active" smallint not null, "orderKey" varchar(255) not null unique, "createdAt" datetime2(3) not null, "updatedAt" datetime2(3) not null);

create table "scimProjectionGrant" ("id" integer identity not null primary key, "connectionId" varchar(8000) not null, "provisioningDomainId" varchar(8000) not null, "scimUserId" integer not null references "scimUser" ("id") on delete cascade, "userId" integer not null references "user" ("id"), "sourceKind" varchar(8000) not null, "sourceId" varchar(8000) not null, "sourceValue" varchar(8000), "role" varchar(8000) not null, "grantKey" varchar(255) not null unique, "createdAt" datetime2(3) not null, "updatedAt" datetime2(3) not null);

create table "scimGroup" ("id" integer identity not null primary key, "connectionId" varchar(8000) not null, "provisioningDomainId" varchar(8000) not null, "revision" integer not null, "displayName" varchar(8000) not null, "displayNameKey" varchar(255) not null unique, "externalId" varchar(8000), "externalIdKey" varchar(255), "orderKey" varchar(255) not null unique, "createdAt" datetime2(3) not null, "updatedAt" datetime2(3) not null);

create table "scimGroupMember" ("id" integer identity not null primary key, "connectionId" varchar(8000) not null, "groupId" integer not null references "scimGroup" ("id") on delete cascade, "scimUserId" integer not null references "scimUser" ("id") on delete cascade, "membershipKey" varchar(255) not null unique, "createdAt" datetime2(3) not null);

create index "scimConnectionBinding_connectionId_idx" on "scimConnectionBinding" ("connectionId");

create index "scimIdentityTombstone_connectionId_idx" on "scimIdentityTombstone" ("connectionId");

create index "scimIdentityTombstone_provisioningDomainId_idx" on "scimIdentityTombstone" ("provisioningDomainId");

create index "scimIdentityTombstone_userId_idx" on "scimIdentityTombstone" ("userId");

create index "scimSubject_profileSourceId_idx" on "scimSubject" ("profileSourceId");

create index "scimUser_connectionId_idx" on "scimUser" ("connectionId");

create index "scimUser_provisioningDomainId_idx" on "scimUser" ("provisioningDomainId");

create index "scimUser_userId_idx" on "scimUser" ("userId");

create index "scimProjectionGrant_connectionId_idx" on "scimProjectionGrant" ("connectionId");

create index "scimProjectionGrant_provisioningDomainId_idx" on "scimProjectionGrant" ("provisioningDomainId");

create index "scimProjectionGrant_scimUserId_idx" on "scimProjectionGrant" ("scimUserId");

create index "scimProjectionGrant_userId_idx" on "scimProjectionGrant" ("userId");

create index "scimGroup_connectionId_idx" on "scimGroup" ("connectionId");

create index "scimGroup_provisioningDomainId_idx" on "scimGroup" ("provisioningDomainId");

create index "scimGroupMember_connectionId_idx" on "scimGroupMember" ("connectionId");

create index "scimGroupMember_groupId_idx" on "scimGroupMember" ("groupId");

create index "scimGroupMember_scimUserId_idx" on "scimGroupMember" ("scimUserId");

create unique index "scimUser_externalIdKey_uidx" on "scimUser" ("externalIdKey") where "externalIdKey" is not null;

create unique index "scimGroup_externalIdKey_uidx" on "scimGroup" ("externalIdKey") where "externalIdKey" is not null;
