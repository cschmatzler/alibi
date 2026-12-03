import { existsSync, readFileSync, statSync, writeSync } from "node:fs";
import Module, { createRequire } from "node:module";
import { dirname, extname, join, resolve } from "node:path";
import { pathToFileURL } from "node:url";
import { parseEnv } from "node:util";

const [, cwd, configPath] = process.argv;
const extensions = [".ts", ".tsx", ".mts", ".cts", ".js", ".jsx", ".mjs", ".cjs"];
const configExtensions = ["", ".js", ".ts", ".mjs", ".cjs", ".mts", ".cts", ".json"];
const fileNames = [
  "auth.ts",
  "auth.tsx",
  "auth.js",
  "auth.jsx",
  "auth.server.js",
  "auth.server.ts",
  "auth/index.ts",
  "auth/index.tsx",
  "auth/index.js",
  "auth/index.jsx",
  "auth/index.server.js",
  "auth/index.server.ts",
];
const locations = ["", "lib/server", "server/auth", "server", "auth", "lib", "utils"];
const candidates = ["", "src", "app"].flatMap((base) =>
  locations.flatMap((location) => fileNames.map((file) => join(base, location, file))),
);

function finish(channel, code, message) {
  writeSync(channel, `${message}\n`);
  process.exit(code);
}

function requireFrom(directory) {
  return createRequire(join(directory, "package.json"));
}

function optionalResolve(require, name) {
  try {
    return require.resolve(name);
  } catch (error) {
    if (error?.code !== "MODULE_NOT_FOUND" && error?.code !== "ERR_PACKAGE_PATH_NOT_EXPORTED")
      throw error;
    return undefined;
  }
}

function localDependency(name) {
  const project = requireFrom(cwd);
  const betterAuthCli = optionalResolve(project, "auth/api");
  const requires = [project, ...(betterAuthCli ? [createRequire(betterAuthCli)] : [])];
  for (const require of requires) {
    const file = optionalResolve(require, name);
    if (file) return import(pathToFileURL(file).href);
  }
  return undefined;
}

function isFile(name) {
  try {
    return statSync(name, { throwIfNoEntry: false })?.isFile();
  } catch (error) {
    if (error?.code === "ENOTDIR") return false;
    throw error;
  }
}

function findSource(path) {
  if (isFile(path)) return path;
  if (extensions.includes(extname(path))) return undefined;
  for (const extension of extensions) {
    if (isFile(path + extension)) return path + extension;
  }
  for (const extension of extensions) {
    const index = join(path, `index${extension}`);
    if (isFile(index)) return index;
  }
  return undefined;
}

function findConfig(path) {
  for (const stem of [path, join(path, "index")]) {
    const file = configExtensions.map((extension) => stem + extension).find(isFile);
    if (file) return file;
  }
  return undefined;
}

function envReference(input, start) {
  const braced = input[start + 1] === "{";
  const nameStart = start + (braced ? 2 : 1);
  const name = (braced ? /^[\w:]+/ : /^\w+/).exec(input.slice(nameStart))?.[0];
  if (!name) return undefined;
  const end = nameStart + name.length;
  if (!braced || input[end] !== "-") {
    return { key: name, end: end + Number(braced && input[end] === "}") };
  }
  const useDefaultForEmpty = name.endsWith(":");
  const key = useDefaultForEmpty ? name.slice(0, -1) : name;
  if (!key) return undefined;
  let depth = 1;
  let fallback = "";
  for (let cursor = end + 1; cursor < input.length; cursor++) {
    const char = input[cursor];
    const next = input[cursor + 1];
    if (char === "\\" && next !== undefined) {
      fallback += next === "{" || next === "}" ? next : char + next;
      cursor++;
      continue;
    }
    if (char === "{") depth++;
    if (char === "}" && --depth === 0)
      return { key, fallback, useDefaultForEmpty, end: cursor + 1 };
    fallback += char;
  }
}

function expandEnv(environment) {
  const resolved = new Map();
  function expand(input, lineage = []) {
    if (input === undefined) return undefined;
    let output = "";
    for (let cursor = 0; cursor < input.length;) {
      if (input[cursor] === "\\" && input[cursor + 1] === "$") {
        output += "$";
        cursor += 2;
        continue;
      }
      const ref = input[cursor] === "$" ? envReference(input, cursor) : undefined;
      if (!ref) {
        output += input[cursor++];
        continue;
      }
      let value;
      if (lineage.includes(ref.key)) {
        if (ref.fallback === undefined) {
          console.warn(
            `Please avoid recursive environment variables ( loop: ${[...lineage, ref.key].join(" > ")} )`,
          );
          return "";
        }
        value = expand(ref.fallback, lineage);
      } else {
        value = resolved.has(ref.key)
          ? resolved.get(ref.key)
          : expand(environment[ref.key], [...lineage, ref.key]);
        if (
          ref.fallback !== undefined &&
          (value === undefined || (value === "" && ref.useDefaultForEmpty))
        ) {
          value = expand(ref.fallback, lineage);
        }
      }
      output += value ?? input.slice(cursor, ref.end);
      cursor = ref.end;
    }
    return output;
  }
  for (const [key, input] of Object.entries(environment)) resolved.set(key, expand(input));
  return resolved;
}

function readDotenv() {
  const inherited = new Set(Object.keys(process.env));
  const environment = Object.assign(Object.create(null), process.env);
  for (const file of [".env", ".env.local"]) {
    const path = resolve(cwd, file);
    if (!statSync(path, { throwIfNoEntry: false })?.isFile()) continue;
    for (const [key, value] of Object.entries(parseEnv(readFileSync(path, "utf8")))) {
      if (!inherited.has(key)) environment[key] = value;
    }
  }
  for (const [key, value] of expandEnv(environment)) {
    if (!inherited.has(key) && !key.startsWith("_")) process.env[key] = value;
  }
}

function authExport(module) {
  return module?.auth ?? module?.default?.auth ?? module?.default ?? module;
}

function rewriteProjectImports(matchers) {
  return ({ types }) => {
    const rewrite = (source) => {
      if (!types.isStringLiteral(source)) return;
      const asset = assetModule(source.value);
      if (asset) {
        source.value = asset;
        return;
      }
      for (const match of matchers) {
        for (const candidate of match(source.value)) {
          const path = findSource(candidate);
          if (path) {
            source.value = path;
            return;
          }
        }
      }
    };
    return {
      visitor: {
        ImportDeclaration: ({ node }) => rewrite(node.source),
        ExportNamedDeclaration: ({ node }) => rewrite(node.source),
        ExportAllDeclaration: ({ node }) => rewrite(node.source),
        ImportExpression: ({ node }) => rewrite(node.source),
        CallExpression: ({ node }) => {
          if (
            types.isImport(node.callee) ||
            (types.isIdentifier(node.callee) &&
              ["require", "import", "jitiImport"].includes(node.callee.name))
          ) {
            rewrite(node.arguments[0]);
          }
        },
      },
    };
  };
}

function projectMatchers(tsconfig) {
  const { getTsconfig, parseTsconfig, createPathsMatcher } = tsconfig;
  const entry = getTsconfig(
    cwd,
    existsSync(join(cwd, "tsconfig.json")) ? "tsconfig.json" : "jsconfig.json",
  );
  const matchers = [];
  const visited = new Set();
  function add(project) {
    if (!project || visited.has(project.path)) return;
    visited.add(project.path);
    const matcher = createPathsMatcher(project);
    if (matcher) matchers.push(matcher);

    let references;
    try {
      const source = readFileSync(project.path, "utf8");
      const withoutComments = source.replace(
        /"(?:\\[\s\S]|[^"\\])*"|\/\/[^\r\n]*|\/\*[\s\S]*?\*\//g,
        (part) => (part.startsWith('"') ? part : ""),
      );
      references = JSON.parse(withoutComments.replace(/,\s*(?=[}\]])/g, "")).references;
    } catch {
      return;
    }
    for (const reference of references ?? []) {
      if (typeof reference?.path !== "string") continue;
      const base = resolve(dirname(project.path), reference.path);
      const file = extname(base) === ".json" ? base : join(base, "tsconfig.json");
      let referenced;
      try {
        referenced = parseTsconfig(file);
      } catch {
        continue;
      }
      add({ path: file, config: referenced });
    }
  }
  add(entry);
  return matchers;
}

async function loadAuth() {
  const c12 = await localDependency("c12");
  let load;
  if (c12) {
    const [tsconfig, typescript, react] = await Promise.all([
      localDependency("get-tsconfig"),
      localDependency("@babel/preset-typescript"),
      localDependency("@babel/preset-react"),
    ]);
    const matchers = tsconfig ? projectMatchers(tsconfig) : [];
    const babel = {
      plugins: [rewriteProjectImports(matchers)],
      presets: [
        ...(typescript ? [[typescript.default, { isTSX: true, allExtensions: true }]] : []),
        ...(react ? [[react.default, { runtime: "automatic" }]] : []),
      ],
    };
    load = async (configFile) => {
      const { config, _configFile } = await c12.loadConfig({
        cwd,
        configFile,
        dotenv: { fileName: [".env", ".env.local"] },
        resolveModule: authExport,
        jitiOptions: { extensions, alias: configurationAliases(), transformOptions: { babel } },
      });
      return _configFile ? config : undefined;
    };
  } else {
    readDotenv();
    const aliases = configurationAliases();
    Module.registerHooks?.({
      resolve(specifier, context, next) {
        const url = Object.hasOwn(aliases, specifier) ? aliases[specifier] : assetModule(specifier);
        return url ? { url, shortCircuit: true } : next(specifier, context);
      },
    });
    load = async (configFile) => {
      const path =
        findConfig(resolve(cwd, configFile)) ??
        findConfig(resolve(cwd, ".config", configFile.replace(/\.config$/, ""))) ??
        findConfig(resolve(cwd, ".config", configFile)) ??
        (isFile(configFile) ? resolve(configFile) : undefined);
      if (!path) return undefined;
      if (extname(path) === ".json") return JSON.parse(readFileSync(path, "utf8"));
      const module = authExport(await import(pathToFileURL(path).href));
      return typeof module === "function" ? await module(undefined) : module;
    };
  }

  const validate = (auth) => {
    if (!auth?.options || !auth.$context) throw new Error("Expected a Better Auth instance");
    return auth;
  };
  if (configPath) {
    const file = existsSync(configPath) ? configPath : resolve(cwd, configPath);
    return validate(await load(file));
  }
  for (const file of candidates) {
    const auth = await load(file);
    if (auth && Object.keys(auth).length) return validate(auth);
  }
}

let auth;
try {
  auth = await loadAuth();
} catch {
  finish(2, 2, "Could not load the Better Auth configuration.");
}
if (!auth) finish(2, 2, "No Better Auth configuration found. Pass --config to select one.");

try {
  const context = await auth.$context;
  const check = context.explicitSchemaCheck;
  const adapter = context.adapter.id;
  if (!check) finish(2, 2, `Schema validation is not available for adapter "${adapter}".`);
  await check();
  const labels = {
    database: "the live database",
    drizzle: "the configured Drizzle schema",
    prisma: "the generated Prisma client model",
  };
  finish(
    1,
    0,
    `Schema check passed against ${check.source ? labels[check.source] : `adapter "${adapter}"`}.`,
  );
} catch (error) {
  if (error instanceof Error && error.code === "SCHEMA_MISMATCH") finish(2, 1, error.message);
  const code = error instanceof Error && typeof error.code === "string" ? ` (${error.code})` : "";
  finish(
    2,
    2,
    `Could not validate the schema${code}. Check the auth configuration and database connection.`,
  );
}
