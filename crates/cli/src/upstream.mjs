import { readFileSync } from "node:fs";
import { createRequire } from "node:module";
import { dirname, join, resolve } from "node:path";
import { pathToFileURL } from "node:url";

const version = "1.7.29";
const args = process.argv.slice(1);

function projectDirectory(args) {
  const shortCwd = ["check", "create-admin", "generate", "init", "migrate", "upgrade"].includes(
    args[0],
  );
  let directory = process.cwd();
  for (let index = 0; index < args.length; index++) {
    const arg = args[index];
    if (arg === "--") break;
    if (arg === "--cwd" || (shortCwd && arg === "-c")) {
      if (index + 1 < args.length) directory = resolve(args[++index]);
    } else if (arg.startsWith("--cwd=")) {
      directory = resolve(arg.slice("--cwd=".length));
    } else if (shortCwd && arg.startsWith("-c") && arg.length > 2) {
      directory = resolve(arg.slice(2));
    }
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
    throw error;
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
  process.argv = [process.execPath, entry, ...args];
  await import(pathToFileURL(entry).href);
} else if (!process.exitCode) {
  console.error(`Install auth@${version} in the Better Auth project before running this command.`);
  process.exitCode = 2;
}
