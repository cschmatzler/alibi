import { mkdir, readFile, symlink, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const published = new URL("../reference-server/node_modules/", import.meta.url);
const instrumentedDateUpdate =
  /\.\$onUpdate\(\(\) => \{\s+(cov_[a-z0-9]+)\(\)\.f\[\d+\]\+\+;\s+\1\(\)\.s\[\d+\]\+\+;\s+return \/\* @__PURE__ \*\/ new Date\(\);\s+\}\)/g;

export function normalizeGeneratedSchema(schema) {
  return schema.replaceAll(instrumentedDateUpdate, ".$onUpdate(() => /* @__PURE__ */ new Date())");
}

export const schemaMatrixProviders = {
  drizzle: ["sqlite", "mysql", "pg"],
  prisma: ["sqlite", "mysql", "postgresql"],
};

const cases = Object.entries(schemaMatrixProviders).flatMap(([generator, dialects]) =>
  dialects.flatMap((provider) =>
    ["default", "serial", "uuid"].flatMap((id) =>
      [false, true].map((extended) => ({ generator, provider, id, extended })),
    ),
  ),
);

function configSource({ generator, provider, id, extended }) {
  const adapterOptions = {
    provider,
    camelCase: extended,
    adapterConfig: { usePlural: extended },
    ...(extended && provider === "pg" ? { schemaName: "custom-auth" } : {}),
  };
  return `
export const options = {
  secret: "cli-schema-matrix-fixture-signing-secret",
  telemetry: { enabled: false },
  advanced: { database: { generateId: ${id === "default" ? "undefined" : JSON.stringify(id)} } },
  ${
    extended
      ? `user: { modelName: "auth_user", additionalFields: {
    notes: { type: "string", required: false },
    flags: { type: "json", defaultValue: { active: true } },
    labels: { type: "string[]", defaultValue: ["joined"] },
    priority: { type: "number", defaultValue: 3, index: true },
    active: { type: "boolean", defaultValue: true },
    kinds: { type: ["one", "two"], defaultValue: "one" },
    updatedCount: { type: "number", bigint: true, required: false },
    billingId: { type: "string", required: false, unique: true },
    lastActivity: { type: "date", required: false, defaultValue: () => new Date() },
    createdBy: {
      type: "string", required: false, references: { model: "user", field: "id", onDelete: "set null" },
    },
  } },`
      : ""
  }
};
options.database = () => ({
  id: ${JSON.stringify(generator)},
  options: ${JSON.stringify(adapterOptions)},
  transaction: async (callback) => callback(),
});
export default { options };
`;
}

export function schemaMatrixCaseName({ generator, provider, id, extended }) {
  return `${generator}-${provider}-${id}-${extended ? "custom" : "core"}`;
}

export async function observeCliSchemaMatrix(root, run, select = () => true) {
  const project = join(root, "schema-matrix");
  const nodeModules = join(project, "node_modules");
  await mkdir(nodeModules, { recursive: true });
  await symlink(fileURLToPath(new URL("auth", published)), join(nodeModules, "auth"), "dir");
  const generateSchema = run
    ? undefined
    : (await import(new URL("auth/dist/api.mjs", published).href)).generateSchema;

  async function observe(input) {
    const { generator, provider, id } = input;
    const directory = join(project, schemaMatrixCaseName(input));
    const config = join(directory, "auth.mjs");
    const file = join(directory, generator === "drizzle" ? "schema.ts" : "schema.prisma");
    await mkdir(directory);
    await writeFile(config, configSource(input));

    const generate = run
      ? async () => {
          const result = await run(directory, [
            "generate",
            "--config",
            config,
            "--output",
            file,
            "--yes",
          ]);
          if (result.code !== 0) {
            throw new Error(
              `${generator}/${provider}/${id}: schema generation exited ${result.code}: ${result.stderr}`,
            );
          }
        }
      : async () => {
          const { options } = await import(pathToFileURL(config).href);
          const result = await generateSchema({ options, file, adapter: options.database() });
          if (result.code) await writeFile(result.fileName, result.code);
        };
    await generate();
    const schema = normalizeGeneratedSchema(await readFile(file, "utf8"));
    await generate();
    const regenerated = normalizeGeneratedSchema(await readFile(file, "utf8"));
    return { ...input, schema, regenerated };
  }

  const results = [];
  const selected = cases.filter(select);
  for (let index = 0; index < selected.length; index += 4) {
    results.push(...(await Promise.all(selected.slice(index, index + 4).map(observe))));
  }
  return results;
}

if (process.argv[1] && pathToFileURL(process.argv[1]).href === import.meta.url) {
  const [generator, provider] = process.argv.slice(2);
  const select =
    generator === undefined
      ? undefined
      : (row) => row.generator === generator && row.provider === provider;
  process.stdout.write(
    JSON.stringify(await observeCliSchemaMatrix(process.cwd(), undefined, select)),
  );
}
