import { createHash } from "node:crypto";
import { mkdir, readFile, readdir, symlink, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

import recipes from "./cli-generate-recipes.json" with { type: "json" };
import { normalizeGeneratedSchema } from "./cli-schema-matrix.mjs";

const published = new URL("../reference-server/node_modules/", import.meta.url);

function configSource({ adapter, dialect, plugins }) {
  const imports = new Set();
  const expressions = plugins.map(({ factory, definition }) => {
    if (!factory) return JSON.stringify(definition);
    if (factory !== "username" && factory !== "twoFactor") {
      throw new Error(`Unknown pinned generator plugin ${factory}`);
    }
    imports.add(factory);
    return `${factory}()`;
  });
  const pluginImport = imports.size
    ? `import { ${[...imports].join(", ")} } from "better-auth/plugins";`
    : "";
  // The explicit flag goes through the CLI's adapter factory. For the other
  // cases the project supplies the authored mock's adapter ID and options.
  const database = dialect === undefined ? `() => (${JSON.stringify(adapter)})` : "{}";
  return `${pluginImport}
export default { options: {
  database: ${database},
  plugins: [${expressions.join(", ")}],
  telemetry: { enabled: false },
} };
`;
}

export async function observePinnedGeneration(root, run) {
  const project = join(root, "pinned-generate");
  const modules = join(project, "node_modules");
  await mkdir(modules, { recursive: true });
  for (const name of ["auth", "better-auth"]) {
    await symlink(fileURLToPath(new URL(name, published)), join(modules, name), "dir");
  }

  const observations = {};
  async function observe([name, probe], index) {
    const cwd = join(project, String(index));
    await mkdir(cwd);
    await writeFile(join(cwd, "auth.mjs"), configSource(probe));
    const args = ["generate", "--config", "auth.mjs", "--output", probe.file, "--yes"];
    if (probe.dialect !== undefined)
      args.push("--adapter", probe.adapter.id, "--dialect", probe.dialect);
    const result = await run(cwd, args, { CI: "1", NODE_ENV: "test" });
    const files = (await readdir(cwd, { withFileTypes: true })).filter(
      (entry) => entry.isFile() && entry.name !== "auth.mjs",
    );
    let output = null;
    let diagnostic = "";
    if (result.code === 0) {
      if (files.length !== 1) throw new Error(`${name}: expected one generated schema`);
      const fileName = files[0].name;
      output = {
        fileName,
        code: normalizeGeneratedSchema(await readFile(join(cwd, fileName), "utf8")),
      };
    } else {
      if (files.length) throw new Error(`${name}: a rejected generation left files on disk`);
      diagnostic = result.stderr.match(/^Error running Better Auth CLI: Error: (.+)$/m)?.[1];
      if (!diagnostic) throw new Error(`${name}: unexpected CLI failure\n${result.stderr}`);
    }
    return [
      name,
      {
        status: result.code,
        output,
        diagnostic,
        probeSha256: createHash("sha256").update(JSON.stringify(probe)).digest("hex"),
      },
    ];
  }

  const entries = Object.entries(recipes);
  for (let index = 0; index < entries.length; index += 4) {
    Object.assign(
      observations,
      Object.fromEntries(
        await Promise.all(
          entries.slice(index, index + 4).map((entry, offset) => observe(entry, index + offset)),
        ),
      ),
    );
  }
  return observations;
}
