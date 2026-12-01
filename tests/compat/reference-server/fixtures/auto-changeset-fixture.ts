import { execFile } from "node:child_process";
import { readFile, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { promisify } from "node:util";

import { collectCliExit } from "./cli-runner";
import { withReleaseSource } from "./release-render-fixture";

const execute = promisify(execFile);

const program = `
import { readFileSync, writeFileSync } from "node:fs";
const [casePath, receiptPath] = process.argv.slice(2);
const fixture = JSON.parse(readFileSync(casePath, "utf8"));
const requests = [];
globalThis.fetch = async (target, options) => {
  const url = new URL(target);
  const authorization = new Headers(options.headers).get("authorization");
  if (url.hostname === "ai-gateway.vercel.sh" && url.pathname === "/v4/ai/language-model") {
    const request = JSON.parse(options.body);
    delete request.headers["user-agent"];
    requests.push({ path: url.pathname, authenticated: authorization === "Bearer fixture-ai", request });
    return Response.json({
      content: [{ type: "text", text: JSON.stringify({ description: fixture.gatewayDescription }) }],
      finishReason: { unified: "stop", raw: "stop" },
      usage: { inputTokens: { total: 3 }, outputTokens: { total: 5 } },
      warnings: [],
    });
  }
  if (url.origin !== process.env.GITHUB_API_URL) throw new Error("Unexpected request");
  requests.push({ path: url.pathname + url.search, authenticated: ["token fixture-github", "Bearer fixture-github"].includes(authorization) });
  if (url.pathname === "/repos/owner/project/pulls/42") {
    return fixture.pull === null
      ? Response.json({ message: "Not Found" }, { status: 404 })
      : Response.json(fixture.pull);
  }
  if (url.pathname === "/repos/owner/project/pulls/42/files") {
    if (url.searchParams.get("page") === "2") return Response.json(fixture.secondPage);
    const headers = fixture.secondPage ? { link: "<" + url.origin + url.pathname + "?page=2&per_page=100>; rel=\\"next\\"" } : {};
    return Response.json(fixture.files, { headers });
  }
  throw new Error("Unexpected request path");
};
await import("./packages/release-tooling/src/commands/auto-changeset.ts");
writeFileSync(receiptPath, JSON.stringify(requests));
`;

interface Case {
  pull: unknown;
  files: unknown[];
  secondPage?: unknown[];
  force?: boolean;
  number?: string;
  withoutGateway?: boolean;
  gatewayDescription?: string;
}

export async function autoChangesetFixture(request: Request) {
  const cases: Case[] = await request.json();
  return withReleaseSource(async (checkout) => {
    const script = join(checkout, "compat-auto-changeset.mjs");
    await writeFile(script, program);
    const observations = [];
    for (const [index, fixture] of cases.entries()) {
      const input = join(checkout, `input-${index}.json`);
      const output = join(checkout, `actions-${index}.txt`);
      const trace = join(checkout, `requests-${index}.json`);
      await Promise.all([writeFile(input, JSON.stringify(fixture)), writeFile(output, "")]);
      const result = await collectCliExit(
        execute(process.execPath, [script, input, trace], {
          cwd: checkout,
          timeout: 20_000,
          env: {
            PATH: process.env.PATH,
            NO_COLOR: "1",
            NODE_ENV: "production",
            GITHUB_REPOSITORY: "owner/project",
            GH_TOKEN: "fixture-github",
            GITHUB_OUTPUT: output,
            GITHUB_API_URL: "http://api.github.example",
            PR_NUMBER: fixture.number ?? "42",
            FORCE: fixture.force ? "true" : undefined,
            AI_GATEWAY_API_KEY: fixture.withoutGateway ? undefined : "fixture-ai",
          },
        }),
      );
      const requests: { path: string }[] = JSON.parse(await readFile(trace, "utf8"));
      requests.sort((left, right) => left.path.localeCompare(right.path));
      observations.push({
        code: result.code,
        stdout: result.stdout,
        diagnostic: result.stderr
          .split(/\n {4}at /)[0]
          ?.replace(/^Error: /gm, "")
          .replace(/ with id UNKNOWN in \d+ms/g, " with id UNKNOWN in <time>")
          .trimEnd(),
        actions: (await readFile(output, "utf8")).replace(/ghadelimiter_[\da-f-]+/g, "<delimiter>"),
        requests,
      });
    }
    return Response.json(observations);
  });
}
