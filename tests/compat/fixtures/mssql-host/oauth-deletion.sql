INSERT INTO "user" ("id", "name", "email", "emailVerified", "createdAt", "updatedAt") VALUES
    ('raw-user-a', 'Owner A', 'raw-owner-a@example.test', 0, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP),
    ('raw-user-b', 'Owner B', 'raw-owner-b@example.test', 0, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP),
    ('raw-user-c', 'Owner C', 'raw-owner-c@example.test', 0, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP);

INSERT INTO "session" ("id", "token", "userId", "expiresAt", "createdAt", "updatedAt") VALUES
    ('raw-session-a', 'raw-session-token-a', 'raw-user-a', CURRENT_TIMESTAMP, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP),
    ('raw-session-b', 'raw-session-token-b', 'raw-user-a', CURRENT_TIMESTAMP, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP),
    ('raw-session-c', 'raw-session-token-c', 'raw-user-b', CURRENT_TIMESTAMP, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP);

INSERT INTO "oauthClient" ("id", "clientId", "userId", "redirectUris") VALUES
    ('raw-client-row-a', 'raw-client-a', 'raw-user-a', '[]'),
    ('raw-client-row-b', 'raw-client-b', 'raw-user-b', '[]'),
    ('raw-client-row-c', 'raw-client-c', NULL, '[]'),
    ('raw-client-row-d', 'raw-client-d', NULL, '[]');
INSERT INTO "oauthResource" ("id", "identifier", "name") VALUES
    ('raw-resource', 'https://raw-resource.example.test', 'Raw resource');
INSERT INTO "oauthClientResource" ("id", "clientId", "resourceId") VALUES
    ('raw-link-a', 'raw-client-a', 'https://raw-resource.example.test'),
    ('raw-link-c', 'raw-client-c', 'https://raw-resource.example.test'),
    ('raw-link-d', 'raw-client-d', 'https://raw-resource.example.test');

INSERT INTO "oauthRefreshToken" ("id", "token", "clientId", "userId", "sessionId", "createdAt", "expiresAt", "scopes") VALUES
    ('raw-refresh-a', 'raw-refresh-token-a', 'raw-client-a', 'raw-user-b', 'raw-session-a', CURRENT_TIMESTAMP, CURRENT_TIMESTAMP, '[]'),
    ('raw-refresh-b', 'raw-refresh-token-b', 'raw-client-b', 'raw-user-b', 'raw-session-b', CURRENT_TIMESTAMP, CURRENT_TIMESTAMP, '[]'),
    ('raw-refresh-c', 'raw-refresh-token-c', 'raw-client-c', 'raw-user-b', 'raw-session-c', CURRENT_TIMESTAMP, CURRENT_TIMESTAMP, '[]'),
    ('raw-refresh-d', 'raw-refresh-token-d', 'raw-client-c', 'raw-user-c', 'raw-session-c', CURRENT_TIMESTAMP, CURRENT_TIMESTAMP, '[]');

INSERT INTO "oauthAccessToken" ("id", "token", "clientId", "userId", "sessionId", "refreshId", "createdAt", "expiresAt", "scopes") VALUES
    ('raw-access-a', 'raw-access-token-a', 'raw-client-c', 'raw-user-c', 'raw-session-a', 'raw-refresh-a', CURRENT_TIMESTAMP, CURRENT_TIMESTAMP, '[]'),
    ('raw-access-b', 'raw-access-token-b', 'raw-client-c', 'raw-user-c', 'raw-session-a', 'raw-refresh-b', CURRENT_TIMESTAMP, CURRENT_TIMESTAMP, '[]'),
    ('raw-access-c', 'raw-access-token-c', 'raw-client-c', 'raw-user-b', 'raw-session-c', NULL, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP, '[]'),
    ('raw-access-d', 'raw-access-token-d', 'raw-client-d', NULL, NULL, NULL, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP, '[]'),
    ('raw-access-e', 'raw-access-token-e', 'raw-client-b', 'raw-user-b', 'raw-session-b', 'raw-refresh-c', CURRENT_TIMESTAMP, CURRENT_TIMESTAMP, '[]'),
    ('raw-access-f', 'raw-access-token-f', 'raw-client-b', 'raw-user-a', NULL, NULL, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP, '[]'),
    ('raw-access-g', 'raw-access-token-g', 'raw-client-c', 'raw-user-c', 'raw-session-c', 'raw-refresh-d', CURRENT_TIMESTAMP, CURRENT_TIMESTAMP, '[]');

INSERT INTO "oauthConsent" ("id", "clientId", "userId", "createdAt", "updatedAt", "scopes") VALUES
    ('raw-consent-a', 'raw-client-c', 'raw-user-a', CURRENT_TIMESTAMP, CURRENT_TIMESTAMP, '[]'),
    ('raw-consent-b', 'raw-client-a', 'raw-user-c', CURRENT_TIMESTAMP, CURRENT_TIMESTAMP, '[]'),
    ('raw-consent-c', 'raw-client-c', 'raw-user-c', CURRENT_TIMESTAMP, CURRENT_TIMESTAMP, '[]');

DELETE FROM "session" WHERE "id" = 'raw-session-a';
SELECT 'session' AS step,
    (SELECT COUNT(*) FROM "oauthAccessToken" WHERE "id" IN ('raw-access-a', 'raw-access-b') AND "sessionId" IS NULL) AS accessRows,
    (SELECT COUNT(*) FROM "oauthRefreshToken" WHERE "id" = 'raw-refresh-a' AND "sessionId" IS NULL) AS refreshRows;

DELETE FROM "oauthRefreshToken" WHERE "id" = 'raw-refresh-c';
SELECT 'refresh' AS step,
    (SELECT COUNT(*) FROM "oauthAccessToken" WHERE "id" = 'raw-access-e') AS accessRows;

BEGIN TRANSACTION;
DELETE FROM "user" WHERE "id" IN ('raw-user-a', 'raw-user-b');
ROLLBACK;
SELECT 'rollback' AS step,
    (SELECT COUNT(*) FROM "oauthAccessToken" WHERE "id" LIKE 'raw-%') AS accessRows,
    (SELECT COUNT(*) FROM "oauthRefreshToken" WHERE "id" LIKE 'raw-%') AS refreshRows,
    (SELECT COUNT(*) FROM "user" WHERE "id" LIKE 'raw-%') AS userRows;

DELETE FROM "user" WHERE "id" IN ('raw-user-a', 'raw-user-b');
SELECT 'user' AS step,
    (SELECT COUNT(*) FROM "oauthAccessToken" WHERE "id" LIKE 'raw-%') AS accessRows,
    (SELECT COUNT(*) FROM "oauthAccessToken" WHERE "id" = 'raw-access-g' AND "sessionId" IS NULL) AS unlinkedAccess,
    (SELECT COUNT(*) FROM "oauthRefreshToken" WHERE "id" = 'raw-refresh-d' AND "sessionId" IS NULL) AS unlinkedRefresh,
    (SELECT COUNT(*) FROM "oauthConsent" WHERE "id" LIKE 'raw-%') AS consentRows,
    (SELECT COUNT(*) FROM "oauthClient" WHERE "id" LIKE 'raw-%') AS clientRows,
    (SELECT COUNT(*) FROM "oauthClientResource" WHERE "id" LIKE 'raw-%') AS linkRows;

DELETE FROM "oauthClient" WHERE "clientId" IN ('raw-client-c', 'raw-client-d');
SELECT 'client' AS step,
    (SELECT COUNT(*) FROM "oauthAccessToken" WHERE "id" LIKE 'raw-%') AS accessRows,
    (SELECT COUNT(*) FROM "oauthRefreshToken" WHERE "id" LIKE 'raw-%') AS refreshRows,
    (SELECT COUNT(*) FROM "oauthConsent" WHERE "id" LIKE 'raw-%') AS consentRows,
    (SELECT COUNT(*) FROM "oauthClientResource" WHERE "id" LIKE 'raw-%') AS linkRows,
    (SELECT COUNT(*) FROM "oauthResource" WHERE "id" = 'raw-resource') AS resourceRows;
