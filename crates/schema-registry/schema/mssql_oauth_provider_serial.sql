-- Generated from Better Auth 1.7.29 by mssql-schema-assets.mjs.

create table "oauthClient" ("id" integer identity not null primary key, "clientId" varchar(255) not null unique, "clientSecret" varchar(8000), "clientDiscoveryId" varchar(8000), "disabled" smallint, "skipConsent" smallint, "enableEndSession" smallint, "subjectType" varchar(8000), "scopes" varchar(8000), "clientCredentialsScopes" varchar(8000), "userId" integer references "user" ("id") on delete cascade, "createdAt" datetime2(3), "updatedAt" datetime2(3), "name" varchar(8000), "uri" varchar(8000), "icon" varchar(8000), "contacts" varchar(8000), "tos" varchar(8000), "policy" varchar(8000), "softwareId" varchar(8000), "softwareVersion" varchar(8000), "softwareStatement" varchar(8000), "redirectUris" varchar(8000) not null, "postLogoutRedirectUris" varchar(8000), "backchannelLogoutUri" varchar(8000), "backchannelLogoutSessionRequired" smallint, "tokenEndpointAuthMethod" varchar(8000), "applicationType" varchar(8000), "jwks" varchar(8000), "jwksUri" varchar(8000), "grantTypes" varchar(8000), "responseTypes" varchar(8000), "requirePKCE" smallint, "dpopBoundAccessTokens" smallint, "referenceId" varchar(8000), "metadata" varchar(8000));

create table "oauthResource" ("id" integer identity not null primary key, "identifier" varchar(255) not null unique, "name" varchar(8000) not null, "accessTokenTtl" integer, "refreshTokenTtl" integer, "signingAlgorithm" varchar(8000), "signingKeyId" varchar(8000), "allowedScopes" varchar(8000), "customClaims" varchar(8000), "dpopBoundAccessTokensRequired" smallint, "disabled" smallint, "createdAt" datetime2(3), "updatedAt" datetime2(3), "policyVersion" integer, "metadata" varchar(8000));

create table "oauthClientResource" ("id" integer identity not null primary key, "clientId" varchar(255) not null references "oauthClient" ("clientId") on delete cascade, "resourceId" varchar(255) not null references "oauthResource" ("identifier") on delete cascade, "metadata" varchar(8000), "createdAt" datetime2(3));

create table "oauthRefreshToken" ("id" integer identity not null primary key, "token" varchar(255) not null unique, "clientId" varchar(255) not null references "oauthClient" ("clientId") on delete cascade, "sessionId" integer references "session" ("id"), "userId" integer not null references "user" ("id"), "referenceId" varchar(8000), "authorizationCodeId" varchar(8000), "resources" varchar(8000), "requestedUserInfoClaims" varchar(8000), "expiresAt" datetime2(3) not null, "createdAt" datetime2(3) not null, "revoked" datetime2(3), "rotatedAt" datetime2(3), "rotationReplayResponse" varchar(8000), "rotationReplayExpiresAt" datetime2(3), "authTime" datetime2(3), "confirmation" varchar(8000), "scopes" varchar(8000) not null);

create table "oauthAccessToken" ("id" integer identity not null primary key, "token" varchar(255) not null unique, "clientId" varchar(255) not null references "oauthClient" ("clientId") on delete cascade, "sessionId" integer references "session" ("id"), "userId" integer references "user" ("id"), "referenceId" varchar(8000), "authorizationCodeId" varchar(8000), "resources" varchar(8000), "requestedUserInfoClaims" varchar(8000), "refreshId" integer references "oauthRefreshToken" ("id"), "expiresAt" datetime2(3) not null, "createdAt" datetime2(3) not null, "revoked" datetime2(3), "confirmation" varchar(8000), "scopes" varchar(8000) not null);

create table "oauthConsent" ("id" integer identity not null primary key, "clientId" varchar(255) not null references "oauthClient" ("clientId") on delete cascade, "userId" integer references "user" ("id"), "referenceId" varchar(8000), "resources" varchar(8000), "requestedUserInfoClaims" varchar(8000), "scopes" varchar(8000) not null, "createdAt" datetime2(3) not null, "updatedAt" datetime2(3) not null);

create table "oauthClientAssertion" ("id" varchar(255) not null primary key, "expiresAt" datetime2(3) not null);

create index "oauthClient_userId_idx" on "oauthClient" ("userId");

create index "oauthClientResource_clientId_idx" on "oauthClientResource" ("clientId");

create index "oauthClientResource_resourceId_idx" on "oauthClientResource" ("resourceId");

create index "oauthRefreshToken_clientId_idx" on "oauthRefreshToken" ("clientId");

create index "oauthRefreshToken_sessionId_idx" on "oauthRefreshToken" ("sessionId");

create index "oauthRefreshToken_userId_idx" on "oauthRefreshToken" ("userId");

create index "oauthRefreshToken_authorizationCodeId_idx" on "oauthRefreshToken" ("authorizationCodeId");

create index "oauthAccessToken_clientId_idx" on "oauthAccessToken" ("clientId");

create index "oauthAccessToken_sessionId_idx" on "oauthAccessToken" ("sessionId");

create index "oauthAccessToken_userId_idx" on "oauthAccessToken" ("userId");

create index "oauthAccessToken_authorizationCodeId_idx" on "oauthAccessToken" ("authorizationCodeId");

create index "oauthAccessToken_refreshId_idx" on "oauthAccessToken" ("refreshId");

create index "oauthConsent_clientId_idx" on "oauthConsent" ("clientId");

create index "oauthConsent_userId_idx" on "oauthConsent" ("userId");

create unique index "oauthClientResource_clientId_resourceId_uidx" on "oauthClientResource" ("clientId", "resourceId");
