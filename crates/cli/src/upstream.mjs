import { readFileSync } from "node:fs";
import { createRequire } from "node:module";
import { dirname, join, resolve } from "node:path";
import { pathToFileURL } from "node:url";

const version = "1.7.29";
const args = process.argv.slice(1);

function projectDirectory(args) {
  const [command] = args;
  const shortCwd = ["check", "create-admin", "generate", "init", "migrate", "upgrade"].includes(
    command,
  );
  // Commander permits repeated -y flags before -c on these commands.
  const cwdFlag = ["create-admin", "generate", "migrate", "upgrade"].includes(command)
    ? /^-y*c/
    : /^-c/;
  const valueOptions = new Map([
    ["create-admin", ["--email", "--password", "--name", "--role", "--data"]],
    ["generate", ["--output", "--adapter", "--dialect"]],
  ]);
  let directory = process.cwd();
  for (let index = 1; index < args.length; index++) {
    const arg = args[index];
    if (arg === "--") break;
    if (
      arg === "--config" ||
      valueOptions.get(command)?.includes(arg) ||
      (command === "init" &&
        arg.startsWith("--") &&
        arg !== "--help" &&
        !arg.includes("=") &&
        arg !== "--cwd")
    ) {
      index++;
      continue;
    }
    const short = shortCwd && arg.match(cwdFlag)?.[0];
    let value;
    if (arg === "--cwd" || arg === short) value = args[++index];
    else if (arg.startsWith("--cwd=")) value = arg.slice("--cwd=".length);
    else if (short) value = arg.slice(short.length);
    if (value !== undefined) directory = resolve(value);
  }
  return directory;
}

function resolveCli(directory) {
  const projectRequire = createRequire(join(directory, "package.json"));
  let entry;
  try {
    entry = projectRequire.resolve("auth/api");
  } catch (error) {
    if (error?.code === "MODULE_NOT_FOUND" || error?.code === "ERR_PACKAGE_PATH_NOT_EXPORTED") {
      return undefined;
    }
    if (error?.code !== "ERR_INVALID_PACKAGE_CONFIG") throw error;

    // Resolving package self-references reads the project's manifest first.
    // Retry from the dependency lookup boundary so the CLI owns that diagnostic.
    const dependencyRequire = createRequire(join(directory, "node_modules", ".alibi-cli.cjs"));
    try {
      entry = dependencyRequire.resolve("auth/api");
    } catch {
      throw error;
    }
  }
  const root = resolve(dirname(entry), "..");
  const metadata = JSON.parse(readFileSync(join(root, "package.json"), "utf8"));
  if (metadata.name !== "auth" || metadata.version !== version) {
    return undefined;
  }
  return typeof metadata.bin?.auth === "string" ? resolve(root, metadata.bin.auth) : undefined;
}

let entry;
try {
  entry = resolveCli(projectDirectory(args)) ?? resolveCli(process.cwd());
} catch (error) {
  const code = typeof error?.code === "string" ? ` (${error.code})` : "";
  console.error(`Could not load the Better Auth CLI${code}.`);
  process.exitCode = 2;
}

if (entry) {
  // Commander chooses its argv layout from Node's --eval flag.
  process.execArgv.length = 0;
  process.argv = [process.execPath, entry, ...args];
  await import(pathToFileURL(entry).href);
} else if (!process.exitCode) {
  console.error(`Install auth@${version} in the Better Auth project before running this command.`);
  process.exitCode = 2;
}
