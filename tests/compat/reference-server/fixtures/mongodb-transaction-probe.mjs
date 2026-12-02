import { mongodbAdapter } from "@better-auth/mongo-adapter";
import { MongoClient } from "mongodb";

const [database, appName] = process.argv.slice(2);
if (!/^alibi_[0-9a-f]{32}$/.test(database ?? "") || !/^alibi-[0-9a-f]{32}$/.test(appName ?? "")) {
  throw new Error("Expected a disposable database name and an isolated client name");
}

const client = new MongoClient(process.env.ALIBI_MONGO_FAILPOINT_URL, { appName });
const adminClient = new MongoClient(process.env.ALIBI_MONGO_FAILPOINT_URL);
const db = client.db(database);
const admin = adminClient.db("admin");
const email = "transaction@example.test";
const where = [{ field: "email", value: email }];
const date = new Date();

async function observe() {
  await db.createCollection("user", { writeConcern: { w: "majority" } });
  // Settle catalog writes before the failpoint starts measuring callback retries.
  await Promise.all([
    db.collection("user").createIndex({ email: 1 }, { name: "user_email_uidx", unique: true }),
    db.collection("session").createIndexes([
      { key: { token: 1 }, name: "session_token_uidx", unique: true },
      { key: { userId: 1 }, name: "session_userId_idx" },
    ]),
    db.collection("account").createIndex({ userId: 1 }, { name: "account_userId_idx" }),
    db.collection("verification").createIndex({ identifier: 1 }, { name: "verification_identifier_idx" }),
  ]);
  const adapter = mongodbAdapter(db, { client })({});
  await adapter.create({
    model: "user", data: { name: "Original", email, emailVerified: false, createdAt: date, updatedAt: date },
  });
  const cases = [
    { name: "terminalCommit", command: "commitTransaction", errorCode: 2, errorLabels: [] },
    { name: "ambiguousCommit", command: "commitTransaction", errorCode: 2, errorLabels: ["UnknownTransactionCommitResult"] },
    { name: "transientWork", command: "findAndModify", errorCode: 112, errorLabels: ["TransientTransactionError"] },
  ];
  const observations = {};
  for (const { name, command, errorCode, errorLabels } of cases) {
    await adapter.update({ model: "user", where, update: { name: "Original" } });
    await admin.command({
      configureFailPoint: "failCommand", mode: { times: 1 },
      data: { failCommands: [command], appName, errorCode, errorLabels },
    });
    let attempts = 0;
    let error = null;
    try {
      await adapter.transaction(async (tx) => {
        attempts += 1;
        await tx.update({ model: "user", where, update: { name: "Transactional" } });
      });
    } catch (failure) {
      if (failure.code !== errorCode) throw failure;
      error = failure.code;
    }
    const stored = await adapter.findOne({ model: "user", where });
    const followUp = await db.command({
      update: "user", updates: [{ q: { email }, u: { $set: { name: "Follow-up" } } }], maxTimeMS: 2000,
    });
    observations[name] = { attempts, error, stored: stored.name, unlocked: followUp.nModified === 1 };
  }
  return observations;
}

try {
  process.stdout.write(JSON.stringify(await observe()));
} finally {
  await admin.command({ configureFailPoint: "failCommand", mode: "off" });
  await Promise.all([client.close(), adminClient.close()]);
}
