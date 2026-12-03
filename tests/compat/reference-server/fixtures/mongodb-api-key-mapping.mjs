import assert from "node:assert/strict";
import { apiKey } from "@better-auth/api-key";
import { mongodbAdapter } from "@better-auth/mongo-adapter";
import { betterAuth } from "better-auth";
import { MongoClient } from "mongodb";

const database = process.argv[2];
assert.match(database ?? "", /^alibi_[0-9a-f]{32}$/);
const client = new MongoClient(process.env.ALIBI_MONGO_URL);
const db = client.db(database);
const baseURL = "http://fixture.example.test";
const fields = {
  name: "credential label",
  key: "credential_digest",
  referenceId: "credential_owner",
  metadata: "credential_metadata",
  remaining: "uses_left",
  lastRequest: "last_used_at",
};
try {
  const auth = betterAuth({
    baseURL,
    secret: "local-mongodb-api-key-mapping-secret",
    database: mongodbAdapter(db, { client }),
    emailAndPassword: { enabled: true },
    rateLimit: { enabled: false },
    logger: { disabled: true },
    plugins: [apiKey({ enableMetadata: true }, {
      schema: { apikey: { modelName: "credential_records", fields } },
    })],
  });
  const signup = await auth.api.signUpEmail({
    body: { email: "worker@example.test", name: "Mongo Owner", password: "local-password-12345" },
    returnHeaders: true,
  });
  // A retried MongoDB signup can emit more than one session cookie. The browser keeps the last value.
  const cookie = signup.headers.getSetCookie().findLast((entry) => entry.startsWith("better-auth.session_token="));
  assert.ok(cookie);
  const headers = { origin: baseURL, cookie: cookie.split(";", 1)[0] };
  const owner = signup.response.user.id;
  const created = await auth.api.createApiKey({
    body: { userId: owner, name: "Mapped key", remaining: 3, metadata: { scope: "native" } },
  });
  const second = await auth.api.createApiKey({ headers, body: { name: "Another key" } });
  const admitted = await auth.api.verifyApiKey({ body: { key: created.key } });
  await auth.api.updateApiKey({ headers, body: { keyId: created.id, name: "Renamed key" } });
  const fetched = await auth.api.getApiKey({ headers, query: { id: created.id } });
  const listed = await auth.api.listApiKeys({ headers, query: { sortBy: "name", sortDirection: "desc" } });
  const collection = db.collection("credential_records");
  const stored = await collection.findOne({ "credential label": "Renamed key" });
  assert.ok(stored);
  const indexes = new Set();
  for (let attempt = 0; attempt < 100; attempt++) {
    for (const index of await collection.indexes()) {
      for (const field of Object.keys(index.key)) indexes.add(field);
    }
    if (indexes.has("credential_digest") && indexes.has("credential_owner")) break;
    await new Promise((resolve) => setTimeout(resolve, 25));
  }
  const collections = await db.listCollections({ name: { $in: ["apikey", "credential_records"] } }).toArray();
  const deleted = await auth.api.deleteApiKey({ headers, body: { keyId: created.id } });
  await auth.api.deleteApiKey({ headers, body: { keyId: second.id } });
  console.log(JSON.stringify({
    collections: collections.map(({ name }) => name).sort(),
    indexes: [...indexes].sort(),
    createdName: created.name,
    admitted: admitted.valid && admitted.key?.referenceId === owner,
    publicRemaining: fetched.remaining,
    listedNames: listed.apiKeys.map(({ name }) => name),
    storedName: stored["credential label"],
    ownerMatches: stored.credential_owner === owner,
    digestStored: typeof stored.credential_digest === "string" && stored.credential_digest !== created.key,
    metadata: JSON.parse(stored.credential_metadata),
    storedRemainingMatches: stored.uses_left === 2,
    lastUsedStored: stored.last_used_at instanceof Date,
    deleted: deleted.success,
    remaining: await collection.countDocuments(),
  }));
} finally {
  await client.close();
}
