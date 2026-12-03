import { execFile, execFileSync } from "node:child_process";
import { mkdir, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { pathToFileURL } from "node:url";
import { promisify } from "node:util";

import pinnedCases from "./pinned-release-collection.json" with { type: "json" };

const readinessCases = [
  [["pending-change"]],
  [["included-change"], ["included-change"]],
  [["included-change", "pending-change"], ["included-change"]],
];
const emptyManifest = {
  repository: "better-auth/better-auth",
  version: "1.8.0",
  commitRef: "abc123",
  entries: [],
  previousTag: "v1.7.2",
  packageMetadata: {},
};

const execute = promisify(execFile);
const gitEnvironment = {
  PATH: process.env.PATH,
  GIT_CONFIG_GLOBAL: "/dev/null",
  GIT_CONFIG_NOSYSTEM: "1",
  GIT_AUTHOR_DATE: "2026-01-01T00:00:00Z",
  GIT_COMMITTER_DATE: "2026-01-01T00:00:00Z",
};

function git(cwd, ...args) {
  return execFileSync("git", args, {
    cwd,
    env: gitEnvironment,
    encoding: "utf8",
    stdio: ["ignore", "pipe", "pipe"],
  }).trim();
}

async function gitFixture(root, name) {
  const cwd = join(root, name);
  await mkdir(cwd);
  git(cwd, "init", "--quiet", "--object-format=sha1", "--initial-branch=main");
  git(cwd, "config", "user.email", "release-test@example.com");
  git(cwd, "config", "user.name", "Release Test");
  return cwd;
}

async function write(cwd, path, text) {
  const target = join(cwd, path);
  await mkdir(dirname(target), { recursive: true });
  await writeFile(target, text);
}

function commit(cwd, message) {
  git(cwd, "add", ".");
  git(cwd, "commit", "--quiet", "-m", message);
}

async function readinessFixture(root, index, [changesets, consumed]) {
  const cwd = await gitFixture(root, `readiness-${index}`);
  await write(cwd, ".changeset/README.md", "# Changesets");
  for (const id of changesets) {
    await write(cwd, `.changeset/${id}.md`, `---\n"better-auth": patch\n---\n\n${id}`);
  }
  if (consumed) await write(cwd, ".changeset/pre.json", JSON.stringify({ changesets: consumed }));
  commit(cwd, "chore: create changeset fixture");
  return cwd;
}

async function tagFixture(root) {
  const cwd = await gitFixture(root, "tag-history");
  const setVersion = (version) =>
    write(
      cwd,
      "packages/better-auth/package.json",
      JSON.stringify({ name: "better-auth", version }),
    );
  await setVersion("1.6.2");
  await write(cwd, "packages/cli/package.json", JSON.stringify({ name: "auth", version: "1.6.2" }));
  commit(cwd, "chore: initialize tag fixture");
  git(cwd, "tag", "v1.6.2");

  // The maintenance release branches away before the first 1.7 prerelease.
  // These small histories model the upstream release boundaries and package declarations.
  async function release(version, packages, pending = false) {
    const path = `.changeset/release-${version.replaceAll(".", "-")}.md`;
    const frontmatter = packages.map((name) => `"${name}": patch`).join("\n");
    await write(cwd, path, `---\n${frontmatter}\n---\n\nDescribe the ${version} release changes.`);
    if (pending) {
      await write(
        cwd,
        ".changeset/future-sso.md",
        '---\n"@better-auth/sso": patch\n---\n\nDocument a future SSO change.',
      );
    }
    commit(cwd, `fix: prepare ${version}`);
    await rm(join(cwd, path));
    await setVersion(version);
    commit(cwd, `chore: release v${version}`);
    git(cwd, "tag", `v${version}`);
  }

  git(cwd, "switch", "--quiet", "-c", "maintenance");
  await release("1.6.27", ["better-auth"]);
  await release("1.6.28", ["better-auth", "@better-auth/electron", "@better-auth/expo"], true);
  git(cwd, "switch", "--quiet", "main");
  for (const version of [
    "1.7.0-beta.0",
    "1.7.0-beta.10",
    "1.7.0-rc.0",
    "1.7.0-rc.5",
    "1.7.0-rc.6",
    "1.7.0",
  ]) {
    await release(version, ["better-auth"]);
  }
  await release("1.7.1", ["better-auth", "auth"]);
  return cwd;
}

function collectArgs(version, branch, commitRef, dryRun = true) {
  return [
    "collect",
    "--version",
    version,
    "--branch",
    branch,
    "--commit-ref",
    commitRef,
    ...(dryRun ? ["--dry-run"] : []),
  ];
}

async function authorFixture(root, run) {
  const cwd = await gitFixture(root, "authors");
  execFileSync("git", ["fast-import", "--quiet"], {
    cwd,
    env: gitEnvironment,
    input: await readFile(new URL("./pinned-release-collection.fast-import", import.meta.url)),
  });
  git(cwd, "switch", "--quiet", "multiple-changesets");
  git(cwd, "tag", "v1.0.0", git(cwd, "rev-list", "--max-parents=0", "HEAD"));
  const commitRef = git(cwd, "rev-parse", "HEAD");
  const squashCommit = git(cwd, "log", "--format=%H", "--fixed-strings", "--grep=(#42)");
  const requested = [];
  const authors = ["octocat", "jane-doe"];
  const server = createServer(async (request, response) => {
    response.setHeader("content-type", "application/json");
    if (request.method === "POST" && request.url === "/graphql") {
      try {
        let body = "";
        for await (const chunk of request) body += chunk;
        const { variables } = JSON.parse(body);
        if (typeof variables?.oid !== "string") throw new Error("Missing Git object ID");
        requested.push(variables.oid);
        response.end(
          JSON.stringify({
            data: {
              repository: {
                object: { authors: { nodes: authors.map((login) => ({ user: { login } })) } },
              },
            },
          }),
        );
      } catch {
        response.writeHead(400).end(JSON.stringify({ message: "Invalid fixture request" }));
      }
      return;
    }
    response.writeHead(404).end(JSON.stringify({ message: "Not Found" }));
  });
  await new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", resolve);
  });
  try {
    const result = await run(cwd, collectArgs("2.0.0", "HEAD", commitRef, false), {
      GH_TOKEN: "fixture-github",
      GITHUB_API_URL: `http://127.0.0.1:${server.address().port}`,
    });
    if (result.status !== 0) throw new Error(result.stderr);
    const { entries } = JSON.parse(
      await readFile(join(cwd, ".release-notes-manifest-2.0.0.json"), "utf8"),
    );
    return {
      input: pinnedCases["multiple-changesets"],
      commitRef,
      squashCommit,
      requested,
      authors,
      entries,
    };
  } finally {
    await new Promise((resolve) => {
      server.close(resolve);
      server.closeAllConnections();
    });
  }
}

export async function observePinnedReleaseChecks(executable, prefix) {
  const root = await mkdtemp(join(tmpdir(), "pinned-release-checks-"));
  const run = async (cwd, args, extra = {}) => {
    const env = {
      ...gitEnvironment,
      NO_COLOR: "1",
      GITHUB_REPOSITORY: "better-auth/better-auth",
      GITHUB_WORKSPACE: cwd,
      ...extra,
    };
    let result;
    try {
      result = {
        status: 0,
        ...(await execute(executable, [...prefix, ...args], { cwd, env, timeout: 15_000 })),
      };
    } catch (error) {
      if (typeof error?.code !== "number") throw error;
      result = { status: error.code, stderr: error.stderr, stdout: error.stdout };
    }
    return {
      status: result.status,
      stdout: result.stdout.replaceAll(root, "<workspace>"),
      stderr: (result.stderr.split(/\n {4}at /)[0] ?? "")
        .replace(/^Error: /, "")
        .trimEnd()
        .replaceAll(root, "<workspace>"),
    };
  };
  try {
    const versions = Object.fromEntries(
      await Promise.all(
        ["1.8.0-beta.1", "1.8.0-beta.01", "v1.8.0"].map(async (version) => [
          version,
          await run(root, ["validate", "--version", version]),
        ]),
      ),
    );
    const readiness = await Promise.all(
      readinessCases.map(async (input, index) => ({
        input,
        command: await run(await readinessFixture(root, index, input), [
          "check-changesets",
          "--branch",
          "HEAD",
        ]),
      })),
    );
    await write(root, "manifest.json", JSON.stringify(emptyManifest));
    await write(root, "rewrites.json", '{"rewrites":[]}');
    const manifest = {
      input: emptyManifest,
      command: await run(root, [
        "render",
        "--manifest",
        "manifest.json",
        "--rewrites",
        "rewrites.json",
        "--output",
        "release.md",
      ]),
    };

    const cwd = await tagFixture(root);
    const releases = Object.fromEntries(
      await Promise.all(
        ["1.7.1", "1.7.0-beta.0", "1.7.0-rc.0", "1.7.0-rc.6", "1.6.28"].map(async (version) => {
          const tag = `v${version}`;
          return [version, await run(cwd, collectArgs(version, tag, git(cwd, "rev-parse", tag)))];
        }),
      ),
    );
    return { versions, readiness, manifest, releases, authors: await authorFixture(root, run) };
  } finally {
    await rm(root, { force: true, recursive: true });
  }
}

if (process.argv[1] && pathToFileURL(process.argv[1]).href === import.meta.url) {
  const [executable] = process.argv.slice(2);
  if (!executable) throw new Error("Missing candidate release CLI");
  process.stdout.write(JSON.stringify(await observePinnedReleaseChecks(executable, ["release"])));
}
