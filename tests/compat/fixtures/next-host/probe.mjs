import assert from "node:assert/strict";
import { once } from "node:events";
import { cp, mkdtemp, rm, symlink } from "node:fs/promises";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

import next from "next";

const fixture = dirname(fileURLToPath(import.meta.url));
const candidate = fileURLToPath(new URL("../../../../packages/frameworks/", import.meta.url));

function cookies(response) {
  return response.headers.getSetCookie().map((entry) => {
    const [nameAndValue, ...options] = entry.split(/;\s*/u);
    return [nameAndValue, ...options.sort()].join("; ");
  }).sort();
}

test("the published and Alibi integrations transfer cookies inside a real Next.js route", { timeout: 120_000 }, async () => {
  process.env.NEXT_TELEMETRY_DISABLED = "1";
  const project = await mkdtemp(join(tmpdir(), "alibi-next-host-"));
  const server = createServer();
  let host;
  try {
    await cp(join(fixture, "app"), join(project, "app"), { recursive: true });
    await cp(candidate, join(project, "candidate"), {
      recursive: true,
      filter: (path) => !path.includes("node_modules"),
    });
    await cp(join(fixture, "package.json"), join(project, "package.json"));
    await symlink(join(fixture, "node_modules"), join(project, "node_modules"), "dir");
    const hostname = "127.0.0.1";
    server.listen(0, hostname);
    await once(server, "listening");
    const { port } = server.address();
    host = next({ dev: true, dir: project, hostname, port, quiet: true, webpack: true });
    await host.prepare();
    server.on("request", host.getRequestHandler());
    const url = `http://${hostname}:${port}/api/auth`;

    async function observe(variant) {
      const logical = await fetch(`${url}/${variant}/logical`);
      assert.equal(logical.status, 200);
      assert.deepEqual(await logical.json(), { logical: true });
      assert.equal(cookies(logical).length, 2);
      assert.ok(cookies(logical).some((entry) => entry.includes("first=value") && entry.includes("HttpOnly")));
      assert.ok(cookies(logical).some((entry) => entry.includes("second=other") && entry.includes("Secure")));
      const forwarded = await fetch(`${url}/${variant}/forward?q=a`, { method: "POST", body: "payload", redirect: "manual" });
      assert.equal(forwarded.status, 307);
      assert.equal(forwarded.headers.get("location"), "/finish?method=POST&payload=payload&q=a");
      assert.equal(cookies(forwarded).length, 2);
      return { logical: cookies(logical), forwarded: cookies(forwarded) };
    }
    assert.deepEqual(await observe("candidate"), await observe("reference"));
  } finally {
    server.closeAllConnections();
    await host?.close?.();
    if (server.listening) await new Promise((resolve) => server.close(resolve));
    await rm(project, { recursive: true, force: true });
  }
});
