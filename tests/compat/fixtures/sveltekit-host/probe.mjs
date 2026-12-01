import assert from "node:assert/strict";
import { cp, mkdtemp, rm, symlink } from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

import { createServer } from "vite";

const fixture = dirname(fileURLToPath(import.meta.url));
const candidate = fileURLToPath(new URL("../../../../packages/frameworks/", import.meta.url));

function cookies(response) {
  return response.headers.getSetCookie().map((entry) => {
    const [nameAndValue, ...options] = entry.split(/;\s*/u);
    return [nameAndValue, ...options.sort()].join("; ");
  }).sort();
}

test("the published and Alibi integrations transfer cookies inside a real SvelteKit request", { timeout: 120_000 }, async () => {
  const project = await mkdtemp(join(tmpdir(), "alibi-sveltekit-host-"));
  let host;
  try {
    await cp(join(fixture, "src"), join(project, "src"), { recursive: true });
    await cp(candidate, join(project, "candidate"), {
      recursive: true,
      filter: (path) => !path.includes("node_modules"),
    });
    for (const file of ["package.json", "svelte.config.js", "vite.config.js"]) {
      await cp(join(fixture, file), join(project, file));
    }
    await symlink(join(fixture, "node_modules"), join(project, "node_modules"), "dir");
    const hostname = "127.0.0.1";
    host = await createServer({ root: project, server: { host: hostname, port: 0 } });
    await host.listen();
    const { port } = host.httpServer.address();
    const url = `http://${hostname}:${port}`;

    async function observe(variant) {
      const logical = await fetch(`${url}/logical/${variant}`);
      assert.equal(logical.status, 200);
      assert.deepEqual(await logical.json(), { logical: true });
      assert.equal(cookies(logical).length, 2);
      assert.ok(cookies(logical).some((entry) => entry.includes("first=value") && entry.includes("HttpOnly")));
      assert.ok(cookies(logical).some((entry) => entry.includes("second=other") && entry.includes("Path=/")));
      const forwarded = await fetch(`${url}/api/auth/${variant}/forward?q=a`, { method: "POST", body: "payload", redirect: "manual" });
      assert.equal(forwarded.status, 307);
      assert.equal(forwarded.headers.get("location"), "/finish?method=POST&payload=payload&q=a");
      assert.equal(cookies(forwarded).length, 2);
      return { logical: cookies(logical), forwarded: cookies(forwarded) };
    }
    assert.deepEqual(await observe("candidate"), await observe("reference"));
  } finally {
    host?.httpServer?.closeAllConnections();
    await host?.close();
    await rm(project, { recursive: true, force: true });
  }
});
