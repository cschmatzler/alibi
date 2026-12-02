import assert from "node:assert/strict";
import { fork } from "node:child_process";
import { once } from "node:events";
import { cp, mkdir, mkdtemp, rm, symlink, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

const fixture = dirname(fileURLToPath(import.meta.url));
const candidate = fileURLToPath(new URL("../../../../packages/frameworks/", import.meta.url));
const hostScript = join(fixture, "host.mjs");

function cookies(response) {
  return response.headers.getSetCookie().map((entry) => {
    const [value, ...attributes] = entry.split(/;\s*/u);
    return [value, ...attributes.sort()].join("; ");
  }).sort();
}

async function inHost(projectFiles, signal, visit) {
  const project = await mkdtemp(join(tmpdir(), "alibi-start-host-"));
  let host;
  try {
    await mkdir(join(project, "src/routes/api"), { recursive: true });
    await Promise.all([
      cp(candidate, join(project, "candidate"), {
        recursive: true,
        filter: (path) => !path.includes("node_modules"),
      }),
      cp(join(fixture, "package.json"), join(project, "package.json")),
      cp(join(fixture, "probe-handlers.mjs"), join(project, "src/probe-handlers.mjs")),
      symlink(join(fixture, "node_modules"), join(project, "node_modules"), "dir"),
      ...Object.entries(projectFiles).map(([file, source]) => writeFile(join(project, file), source)),
    ]);
    host = fork(hostScript, [], { cwd: project, execArgv: [], silent: true });
    let output = "";
    const capture = (chunk) => { output += chunk; };
    host.stdout.on("data", capture);
    host.stderr.on("data", capture);
    const [port] = await Promise.race([
      once(host, "message", { signal }),
      once(host, "exit", { signal }).then(([code]) => {
        throw new Error(`Start host exited with ${code}\n${output}`);
      }),
    ]);
    try {
      await visit(`http://127.0.0.1:${port}/api/auth`);
    } catch (error) {
      if (output) error.message += `\n${output}`;
      throw error;
    }
  } finally {
    if (host?.pid && host.exitCode === null && host.signalCode === null) {
      const exited = once(host, "exit");
      host.kill("SIGTERM");
      await exited;
    }
    await rm(project, { recursive: true, force: true });
  }
}

function tanstackProject(renderer, plugin, pluginOptions, integration) {
  return {
    "vite.config.mjs": `
      import { tanstackStart } from "@tanstack/${renderer}-start/plugin/vite";
      import adapter from "${plugin}";
      export default { plugins: [tanstackStart(), adapter(${pluginOptions})] };
    `,
    "src/router.tsx": `
      import { createRouter } from "@tanstack/${renderer}-router";
      import { routeTree } from "./routeTree.gen";
      export function getRouter() { return createRouter({ routeTree }); }
    `,
    "src/routes/__root.tsx": `
      import { createRootRoute } from "@tanstack/${renderer}-router";
      export const Route = createRootRoute();
    `,
    "src/routes/api/auth.ts": `
      import { createFileRoute } from "@tanstack/${renderer}-router";
      import { tanstackStartCookies as reference } from "better-auth/${integration}";
      import { tanstackStartCookies as candidate } from "../../../candidate/${integration.replace("/", "-")}.mjs";
      import { logicalCookies } from "../../probe-handlers.mjs";
      export const Route = createFileRoute("/api/auth")({
        server: { handlers: { GET: logicalCookies(reference, candidate) } },
      });
    `,
  };
}

for (const [renderer, plugin, options, integration] of [
  ["react", "@vitejs/plugin-react", "", "tanstack-start"],
  ["solid", "vite-plugin-solid", "{ ssr: true }", "tanstack-start/solid"],
]) {
  test(`TanStack Start for ${renderer} writes logical cookies from both adapters`, { timeout: 60_000 }, async ({ signal }) => {
    await inHost(tanstackProject(renderer, plugin, options, integration), signal, async (url) => {
      const observe = async (variant) => {
        const response = await fetch(`${url}?variant=${variant}`, { signal });
        const body = await response.text();
        assert.equal(response.status, 200, body);
        assert.deepEqual(JSON.parse(body), { logical: true });
        const observed = cookies(response);
        assert.equal(observed.length, 2);
        assert.ok(observed.some((entry) => entry.includes("first=value") && entry.includes("HttpOnly")));
        assert.ok(observed.some((entry) => entry.includes("second=other") && entry.includes("Secure")));
        return observed;
      };
      assert.deepEqual(await observe("candidate"), await observe("reference"));
    });
  });
}

test("SolidStart forwards a request and the original response through both adapters", { timeout: 60_000 }, async ({ signal }) => {
  const project = {
    "vite.config.mjs": `
      import { solidStart } from "@solidjs/start/config";
      export default { plugins: [solidStart()] };
    `,
    "src/app.jsx": "export default function App() { return null; }",
    "src/entry-client.jsx": `
      import { mount, StartClient } from "@solidjs/start/client";
      mount(() => <StartClient />, document.getElementById("app"));
    `,
    "src/entry-server.jsx": `
      import { createHandler } from "@solidjs/start/server";
      export default createHandler(() => null);
    `,
    "src/routes/api/auth.ts": `
      import { toSolidStartHandler as reference } from "better-auth/solid-start";
      import { toSolidStartHandler as candidate } from "../../../candidate/solid-start.mjs";
      import { forward } from "../../probe-handlers.mjs";
      const handlers = { candidate: candidate({ handler: forward }), reference: reference({ handler: forward }) };
      export function POST(event) {
        return handlers[new URL(event.request.url).searchParams.get("variant")].POST(event);
      }
    `,
  };
  await inHost(project, signal, async (url) => {
    const observe = async (variant) => {
      const response = await fetch(`${url}?variant=${variant}&q=a`, { method: "POST", body: "payload", redirect: "manual", signal });
      assert.equal(response.status, 307, await response.text());
      assert.equal(response.headers.get("location"), "/finish?method=POST&payload=payload&q=a");
      const observed = cookies(response);
      assert.equal(observed.length, 2);
      assert.ok(observed.some((entry) => entry.includes("first=value")));
      assert.ok(observed.some((entry) => entry.includes("second=other")));
      return observed;
    };
    assert.deepEqual(await observe("candidate"), await observe("reference"));
  });
});
