import { execFile } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, realpathSync } from "node:fs";
import { mkdir, mkdtemp, readFile, rm, symlink, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { delimiter, dirname, join, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { promisify } from "node:util";

import configRecipes from "./cli-get-config-recipes.json" with { type: "json" };
import infoRecipes from "./cli-info-recipes.json" with { type: "json" };

const execute = promisify(execFile);
const published = new URL("../reference-server/node_modules/", import.meta.url);
const recipes = { ...infoRecipes, ...configRecipes };

export async function observeCliInfo(name, run) {
  // Captured at the subprocess or config-loader boundary of the pinned callbacks.
  if (!Object.hasOwn(recipes, name)) return null;
  const { files, invocations } = recipes[name];
  const root = await mkdtemp(join(tmpdir(), "alibi-cli-info-"));
  const project = join(root, "project");
  try {
    await mkdir(project);
    // Let fake, project-local installations override the real packages used by the loader.
    await mkdir(join(root, "node_modules"));
    for (const pkg of ["auth", "better-auth"]) {
      await symlink(fileURLToPath(new URL(pkg, published)), join(root, "node_modules", pkg), "dir");
    }
    for (const [file, contents] of files) {
      const target = join(project, file);
      await mkdir(dirname(target), { recursive: true });
      await writeFile(target, contents);
    }

    const runs = [];
    for (const {
      argv,
      withoutClipboard,
      directory,
      directories,
      command,
      observeFiles,
      environment,
      observeLoader,
      processDirectory,
    } of invocations) {
      for (const name of directories ?? []) {
        await mkdir(join(project, name), { recursive: true });
      }
      let path = [dirname(process.execPath), process.env.PATH].join(delimiter);
      if (withoutClipboard) {
        // The wrapper needs Node on PATH. Expose that one executable without any clipboard tool.
        path = join(root, "bin");
        await mkdir(path);
        await symlink(process.execPath, join(path, "node"));
      }
      const fileState = () =>
        Object.fromEntries(observeFiles.map((name) => [name, existsSync(join(project, name))]));
      const before = observeFiles && fileState();
      const cwd = directory ? join(project, directory) : project;
      const decoy = processDirectory === "decoy" && (await mkdtemp(join(root, "decoy-")));
      const args = argv.map((arg) =>
        arg.startsWith("/pinned-project/")
          ? join(project, arg.slice("/pinned-project/".length))
          : arg,
      );
      if (decoy) args.push("--cwd", cwd);
      const env = Object.fromEntries(environment ?? []);
      let observationFile;
      let output;
      let outputExisted;
      if (observeLoader) {
        observationFile = join(root, "config-observation.json");
        const entry = realpathSync(fileURLToPath(new URL("auth/dist/index.mjs", published)));
        if (observeLoader === "placeholder") {
          const outputArgument = args[args.indexOf("--output") + 1];
          output = resolve(cwd, outputArgument);
          outputExisted = existsSync(output);
        }
        env.NODE_OPTIONS = `--import=${new URL("./observe-cli-config.mjs", import.meta.url).href}`;
        env.ALIBI_CLI_CONFIG_OBSERVATION = JSON.stringify({
          entry: pathToFileURL(entry).href,
          kind: observeLoader,
          receipt: observationFile,
          output,
          ...(decoy && { decoyOutput: resolve(decoy, args[args.indexOf("--output") + 1]) }),
        });
      }
      const result = await run(decoy || cwd, [command ?? "info", ...args], path, env);
      const probeSha256 = createHash("sha256")
        .update(
          JSON.stringify({
            argv,
            files,
            withoutClipboard,
            ...(directory && { directory }),
            ...(directories && { directories }),
            ...(command && { command }),
            ...(environment && { environment }),
            ...(observeLoader && { observeLoader }),
            ...(processDirectory && { processDirectory }),
          }),
        )
        .digest("hex");
      runs.push({
        probeSha256,
        code: result.code,
        ...(observationFile && {
          loader: {
            ...JSON.parse(await readFile(observationFile, "utf8")),
            ...(output && { outputExisted }),
          },
        }),
        ...(observeFiles && { files: { before, after: fileState() } }),
        stdout: result.stdout
          .replaceAll(root, "<workspace>")
          .replaceAll(/^([ \t]*"freeMemory": ")\d+(?:\.\d+)? GB(")/gm, "$1<available memory>$2")
          .replaceAll(/^([ \t]*freeMemory: )\d+(?:\.\d+)? GB$/gm, "$1<available memory>"),
        stderr: result.stderr
          .replaceAll(root, "<workspace>")
          .replaceAll(
            /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z(?= WARN \[Better Auth\]:)/gm,
            "<timestamp>",
          )
          .replaceAll(/^\(node:\d+\)/gm, "(node:<pid>)"),
      });
    }
    return runs;
  } finally {
    await rm(root, { force: true, recursive: true });
  }
}

if (process.argv[1] && pathToFileURL(process.argv[1]).href === import.meta.url) {
  const [, , executable, name] = process.argv;
  if (!executable) throw new Error("Missing candidate CLI");
  const receipt = await observeCliInfo(name, async (cwd, args, PATH, environment) => {
    try {
      return {
        code: 0,
        ...(await execute(executable, ["better-auth", ...args], {
          cwd,
          timeout: 10_000,
          env: { ...environment, PATH, NO_COLOR: "1", BETTER_AUTH_TELEMETRY: "false" },
        })),
      };
    } catch (error) {
      if (typeof error?.code !== "number") throw error;
      return { code: error.code, stdout: error.stdout, stderr: error.stderr };
    }
  });
  process.stdout.write(JSON.stringify(receipt));
}
