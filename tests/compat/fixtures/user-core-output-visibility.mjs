import assert from "node:assert/strict";
import { readFile, writeFile } from "node:fs/promises";
import { memoryAdapter } from "../reference-server/node_modules/@better-auth/memory-adapter/dist/index.mjs";
import { parseUserOutput } from "../reference-server/node_modules/better-auth/dist/db/schema.mjs";
import { pin } from "./support/pinned-upstream.mjs";

assert.equal(JSON.parse(await readFile(new URL("../reference-server/node_modules/better-auth/package.json", import.meta.url))).version, pin.version);
assert.equal(JSON.parse(await readFile(new URL("../reference-server/node_modules/@better-auth/memory-adapter/package.json", import.meta.url))).version, pin.version);
const cases = [];
for (const field of ["name", "id", "email", "emailVerified", "image", "createdAt", "updatedAt"]) {
  const input = { id: "owner", name: "Owner", email: "owner@example.com", emailVerified: false, image: null, createdAt: new Date(0), updatedAt: new Date(0) };
  const type = field.endsWith("At") ? "date" : field === "emailVerified" ? "boolean" : "string";
  const options = { user: { additionalFields: { [field]: { type, returned: false } } } };
  const adapter = memoryAdapter({ user: [input] })(options);
  const trusted = await adapter.findOne({ model: "user", where: [{ field: "id", value: "owner" }] });
  const output = parseUserOutput(options, trusted);
  assert.ok(Object.hasOwn(trusted, field));
  assert.ok(!Object.hasOwn(output, field));
  cases.push({ field, type, input, trusted, output });
}
assert.equal(cases.length, 7);
await writeFile(new URL("../../../crates/core/src/store/user_core_visibility_cases.json", import.meta.url), JSON.stringify({ better_auth: pin.version, cases }) + "\n");
console.log(`${cases.length} actual core user returned:false projection cases`);
