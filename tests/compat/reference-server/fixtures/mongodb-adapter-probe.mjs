import { mongodbAdapter } from "@better-auth/mongo-adapter";
import { passkey } from "@better-auth/passkey";
import { betterAuth } from "better-auth";
import { Binary, MongoClient, ObjectId } from "mongodb";

const mode = process.argv[2];
const database = process.argv[3];
const verificationSource = process.argv[4] ?? "application";
if (
  (mode !== "objectId" && mode !== "uuid") ||
  !/^alibi_[0-9a-f]{32}$/.test(database ?? "") ||
  !["application", "plugin"].includes(verificationSource)
) {
  throw new Error("Expected an ID mode and a disposable MongoDB database name");
}

const client = new MongoClient(process.env.ALIBI_MONGO_URL);
const db = client.db(database);
const now = new Date("2026-03-01T10:20:30.123Z");
const time = (date) => date.toISOString();
const eq = (field, value) => ({ field, value });

async function observe() {
  const additionalFields = {
    label: {
      type: "string", required: false, fieldName: "label_cell", index: true, defaultValue: () => "initial",
      transform: {
        input: (value) => `${value}:bound`,
        output: (stored) => {
          if (stored === "reject") throw new Error("verification field projection rejected");
          return { stored };
        },
      },
    },
    payload: { type: "json", required: false, index: true, transform: { output: (stored) => ({ stored }) } },
    labels: { type: "string[]", required: false, index: true },
    flag: { type: "boolean", required: false, unique: true, fieldName: "flag_cell", transform: { output: (stored) => ({ stored }) } },
    rotated: { type: "string", required: false, onUpdate: () => "renewed" },
  };
  const plugins = [passkey()];
  if (verificationSource === "plugin") {
    plugins.push({
      id: "verification-field-probe",
      schema: { verification: { fields: additionalFields } },
    });
  }
  const { adapter, internalAdapter } = await betterAuth({
    database: mongodbAdapter(db, { client, usePlural: true }),
    baseURL: "http://fixture.example.test",
    secret: "local-mongodb-verification-field-probe-secret",
    plugins,
    ...(verificationSource === "application" ? { verification: { additionalFields } } : {}),
    advanced: { database: { joins: true, ...(mode === "uuid" ? { generateId: "uuid" } : {}) } },
    user: { additionalFields: { uses: { type: "number", required: false } } },
  }).$context;
  const id = (sequence) =>
    mode === "uuid" ? `51bfaaaa-460d-4372-9dc1-240c1b83000${sequence}` : `5c886e4ff47138388e0405e${sequence}`;
  for (const [sequence, name, email] of [
    [1, "Alice", "Alice+dev@example.test"],
    [2, "Bob", "Bob@example.test"],
  ]) {
    await adapter.create({
      model: "user", forceAllowId: true,
      data: { id: id(sequence), name, email, emailVerified: false, uses: 0, createdAt: now, updatedAt: now },
    });
  }
  for (const [sequence, owner, token] of [[3, 1, "first"], [4, 1, "second"], [5, 2, "third"]]) {
    await adapter.create({
      model: "session", forceAllowId: true,
      data: { id: id(sequence), token, userId: id(owner), expiresAt: now, createdAt: now, updatedAt: now },
    });
  }

  const users = await adapter.findMany({
    model: "user", select: ["id", "name"],
    where: [{ field: "email", operator: "ends_with", value: "@EXAMPLE.TEST", mode: "insensitive" }],
    sortBy: { field: "name", direction: "desc" }, offset: 1, limit: 1,
  });
  const joined = await adapter.findOne({
    model: "user", where: [eq("id", id(1))], join: { session: { limit: 1 } },
  });
  const claims = await Promise.all([0, 1].map(() => adapter.incrementOne({
    model: "user", where: [eq("id", id(1)), eq("emailVerified", false)],
    increment: { uses: 1 }, set: { emailVerified: true },
  })));
  const consumed = await adapter.consumeOne({ model: "session", where: [eq("token", "second")] });
  const failure = new Error("fixture rollback");
  let rolledBack = false;
  try {
    await adapter.transaction(async (tx) => {
      await tx.updateMany({ model: "user", where: [], update: { name: "rolled back" } });
      throw failure;
    });
  } catch (error) {
    if (error !== failure) throw error;
    rolledBack = true;
  }
  const persisted = await adapter.findOne({ model: "user", where: [eq("id", id(1))] });
  const rawUser = await db.collection("users").findOne({ email: "Alice+dev@example.test" });
  const rawSession = await db.collection("sessions").findOne({ token: "first" });
  const passkeyData = {
    userId: id(1), credentialID: "mongo-credential", publicKey: "fixture-public", counter: 1,
    deviceType: "singleDevice", backedUp: false, name: undefined, transports: null, aaguid: undefined,
  };
  const createdPasskey = await adapter.create({ model: "passkey", data: passkeyData });
  const storedPasskey = await adapter.findOne({ model: "passkey", where: [eq("id", createdPasskey.id)] });
  const optionalPasskeyFields = ({ name, transports, createdAt, aaguid }) => ({ name, transports, createdAt, aaguid });
  let uuidForms = null;
  if (mode === "uuid") {
    const uuid = id(1);
    const wrapped = `{${uuid}}`;
    const urn = `urn:uuid:${uuid}`;
    const spellings = [uuid, uuid.toUpperCase(), uuid.replaceAll("-", ""), wrapped, urn, `${uuid}\n`];
    const matches = [];
    for (const spelling of spellings) {
      const observed = await adapter.findOne({ model: "user", where: [eq("id", spelling)], select: ["id"] });
      matches.push(observed?.id === uuid);
    }
    const wrappedCount = await adapter.count({
      model: "user", where: [{ field: "id", value: [wrapped, urn], operator: "in" }],
    });
    await adapter.create({
      model: "session", data: { token: "wrapped-owner", userId: wrapped, expiresAt: now, createdAt: now, updatedAt: now },
    });
    const linked = await db.collection("sessions").findOne({ token: "wrapped-owner" });
    uuidForms = { matches, wrappedCount, storedOwner: linked.userId };
  }
  const wireId = (id) => id instanceof ObjectId ? "objectId" : id instanceof Binary && id.sub_type === 4 ? "uuid" : typeof id;
  const projectSession = (session) => ({
    id: session.id, token: session.token, userId: session.userId, expiresAt: time(session.expiresAt),
  });

  const identifier = "configured-verification-fields";
  const rows = db.collection("verifications");
  const selected = ({ value, label, payload, labels, flag, rotated }) => ({ value, label, payload, labels, flag, rotated });
  const createVerification = (value, second, fields) => {
    const at = new Date(Date.parse("2099-12-01T04:05:06.789Z") + second * 1000);
    return internalAdapter.createVerificationValue({
      identifier, value, ...fields, createdAt: at, updatedAt: at, expiresAt: new Date(+at + 86_400_000),
    });
  };
  const created = await createVerification("older", 0, {
    payload: { z: 1, a: [true, null] }, labels: ["a", "b"], flag: true, ignored: "unknown",
  });
  await createVerification("newer", 1, { label: "latest" });
  const raw = await rows.findOne({ identifier, value: "older" });
  const physical = { label: raw.label_cell, payload: raw.payload, flag: raw.flag_cell, hasRotated: Object.hasOwn(raw, "rotated") };
  const updated = await internalAdapter.updateVerificationByIdentifier(identifier, { label: "changed", payload: null, flag: false });
  const found = await internalAdapter.findVerificationValue(identifier);
  await rows.updateOne({ identifier, value: "newer" }, { $set: { label_cell: "reject" } });
  let rejected = false;
  try {
    await internalAdapter.consumeVerificationValue(identifier);
  } catch (error) {
    if (error.message !== "verification field projection rejected") throw error;
    rejected = true;
  }
  const afterRejection = await rows.countDocuments({ identifier });
  await rows.updateOne({ identifier, value: "newer" }, { $set: { label_cell: "recovered" } });
  const verification = await internalAdapter.consumeVerificationValue(identifier);
  let declaredIndexes;
  for (let attempt = 0; attempt < 100; attempt += 1) {
    declaredIndexes = await rows.indexes();
    if (declaredIndexes.length >= 4) break;
    await new Promise((resolve) => setTimeout(resolve, 10));
  }
  const indexes = Object.fromEntries(declaredIndexes
    .filter((index) => index.name !== "_id_")
    .map((index) => [index.name, {
      key: index.key, unique: index.unique === true, partial: index.partialFilterExpression ?? null,
    }]));
  const verificationFields = {
    created: selected(created), updated: selected(updated), found: selected(found),
    physical, indexes, rejected, afterRejection, consumed: selected(verification),
    missing: await internalAdapter.findVerificationValue(identifier) === null,
  };
  return {
    users,
    joined: joined.session.map(projectSession),
    won: claims.filter(Boolean).length,
    consumed: projectSession(consumed),
    missing: await adapter.findOne({ model: "session", where: [eq("token", "second")], select: ["token"] }),
    remaining: await adapter.count({ model: "session", where: [eq("userId", id(1))] }),
    rolledBack,
    persisted: { name: persisted.name, emailVerified: persisted.emailVerified, uses: persisted.uses },
    passkey: {
      created: optionalPasskeyFields(createdPasskey),
      stored: optionalPasskeyFields(storedPasskey),
    },
    uuidForms,
    verificationFields,
    wire: { id: wireId(rawUser._id), owner: wireId(rawSession.userId), date: time(rawSession.expiresAt) },
  };
}

try {
  process.stdout.write(JSON.stringify(await observe()));
} finally {
  await client.close();
}
