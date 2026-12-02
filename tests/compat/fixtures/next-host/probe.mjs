import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { once } from "node:events";
import { cp, mkdtemp, rm, symlink } from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

const fixture = dirname(fileURLToPath(import.meta.url));
const candidate = fileURLToPath(new URL("../../../../packages/frameworks/", import.meta.url));
const nextCli = fileURLToPath(import.meta.resolve("next/dist/bin/next"));

function cookies(response) {
  return response.headers.getSetCookie().map((entry) => {
    const [nameAndValue, ...options] = entry.split(/;\s*/u);
    return [nameAndValue, ...options.sort()].join("; ");
  }).sort();
}

test("the published and Alibi integrations transfer cookies inside a real Next.js route", { timeout: 120_000 }, async ({ signal }) => {
  const project = await mkdtemp(join(tmpdir(), "alibi-next-host-"));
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
    host = spawn(process.execPath, [nextCli, "dev", "--webpack", "--hostname", hostname, "--port", "0"], {
      cwd: project,
      env: { ...process.env, NEXT_TELEMETRY_DISABLED: "1" },
      stdio: ["ignore", "pipe", "pipe"],
      signal,
    });
    const origin = await new Promise((resolve, reject) => {
      let output = "";
      const read = (chunk) => {
        output += chunk;
        const origin = output.match(/Local:\s+(http:\/\/127\.0\.0\.1:\d+)/u)?.[1];
        if (origin && /Ready in/u.test(output)) resolve(origin);
      };
      host.stdout.on("data", read);
      host.stderr.on("data", read);
      host.once("error", reject);
      host.once("exit", (code) => reject(new Error(`Next.js exited with ${code}\n${output}`)));
    });
    const url = `${origin}/api/auth`;

    async function observe(variant) {
      const logical = await fetch(`${url}?variant=${variant}&mode=logical`);
      assert.equal(logical.status, 200);
      assert.deepEqual(await logical.json(), { logical: true });
      assert.equal(cookies(logical).length, 2);
      assert.ok(cookies(logical).some((entry) => entry.includes("first=value") && entry.includes("HttpOnly")));
      assert.ok(cookies(logical).some((entry) => entry.includes("second=other") && entry.includes("Secure")));
      const forwarded = await fetch(`${url}?variant=${variant}&mode=forward&q=a`, { method: "POST", body: "payload", redirect: "manual" });
      assert.equal(forwarded.status, 307);
      assert.equal(forwarded.headers.get("location"), "/finish?method=POST&payload=payload&q=a");
      assert.equal(cookies(forwarded).length, 2);
      return { logical: cookies(logical), forwarded: cookies(forwarded) };
    }
    assert.deepEqual(await observe("candidate"), await observe("reference"));
  } finally {
    if (host?.pid && host.exitCode === null && host.signalCode === null) {
      const exited = once(host, "exit");
      host.kill("SIGTERM");
      await exited;
    }
    await rm(project, { recursive: true, force: true });
  }
});
