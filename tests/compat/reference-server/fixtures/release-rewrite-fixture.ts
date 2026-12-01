import { execFile } from "node:child_process";
import { mkdir, readFile, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { promisify } from "node:util";

import { collectCliExit } from "./cli-runner";
import { withReleaseSource } from "./release-render-fixture";

const execute = promisify(execFile);
const oidcToken = "e30.eyJleHAiOjQxMDI0NDQ4MDB9.signature";
const expiredOidcToken = "e30.eyJleHAiOiIxIn0.signature";

const program = `
import { readFileSync, writeFileSync } from "node:fs";
import { runReleaseNotes } from "./packages/release-tooling/src/release-notes/pipeline.ts";
import { runCommand } from "./packages/release-tooling/src/command.ts";
const [contextPath, outputPath, replyPath, receiptPath] = process.argv.slice(2);
const replies = JSON.parse(readFileSync(replyPath, "utf8"));
const requests = [];
globalThis.fetch = async (target, options) => {
  const url = new URL(target);
  if (url.hostname !== "ai-gateway.vercel.sh" || url.pathname !== "/v4/ai/language-model") {
    throw new Error("Unexpected Gateway address");
  }
  const headers = new Headers(options.headers);
  const body = JSON.parse(options.body);
  delete body.headers["user-agent"];
  requests.push({
    body, model: headers.get("ai-language-model-id"),
    specification: headers.get("ai-language-model-specification-version"),
    protocol: headers.get("ai-gateway-protocol-version"),
    streaming: headers.get("ai-language-model-streaming"),
    authMethod: headers.get("ai-gateway-auth-method"),
    authenticated: ["Bearer fixture-token", "Bearer ${oidcToken}"].includes(headers.get("authorization")),
  });
  const reply = replies.shift();
  if (reply === undefined) throw new Error("Unexpected Gateway call");
  if (reply.http) {
    return Response.json(reply.http.body, { status: reply.http.status, headers: reply.http.headers });
  }
  return Response.json({
    content: [{ type: "text", text: reply.text ?? JSON.stringify(reply) }],
    finishReason: { unified: "stop", raw: "stop" },
    usage: { inputTokens: { total: 3 }, outputTokens: { total: 5 } },
    warnings: [],
  });
};
await runCommand(() => runReleaseNotes({ type: "rewrite", contextPath, outputPath }));
writeFileSync(receiptPath, JSON.stringify(requests));
`;

export async function releaseRewriteFixture(request: Request) {
  const cases = (await request.json()) as {
    context: unknown;
    replies: unknown[];
    credentials?: "api-key" | "both" | "oidc" | "none" | "expired-oidc" | "malformed-oidc";
    oidcCache?: "valid" | "expired" | "invalid";
    actionsFile?: "relative" | "missing";
  }[];
  return withReleaseSource(async (checkout) => {
    const script = join(checkout, "compat-release-rewrite.mjs");
    await writeFile(script, program);
    const observations = [];
    const workspace = join(checkout, "workspace");
    await mkdir(workspace);
    for (const [index, input] of cases.entries()) {
      const context = join(checkout, `context-${index}.json`);
      const output = join(checkout, `rewrites-${index}.json`);
      const replies = join(checkout, `replies-${index}.json`);
      const requests = join(checkout, `requests-${index}.json`);
      const actionsName = `actions-${index}.txt`;
      const actions = join(checkout, actionsName);
      await Promise.all([
        writeFile(context, JSON.stringify(input.context)),
        writeFile(replies, JSON.stringify(input.replies)),
        input.actionsFile !== "missing" && writeFile(actions, ""),
      ]);
      const credentials = input.credentials ?? "api-key";
      const data = join(checkout, `data-${index}`);
      let cwd = checkout;
      if (input.oidcCache) {
        const project = join(checkout, `project-${index}`);
        const config = join(project, ".vercel");
        const tokens = join(data, "com.vercel.token");
        cwd = join(project, "nested");
        await Promise.all(
          [config, cwd, tokens].map((directory) => mkdir(directory, { recursive: true })),
        );
        const token = { valid: oidcToken, expired: expiredOidcToken, invalid: {} }[input.oidcCache];
        await Promise.all([
          writeFile(join(config, "project.json"), JSON.stringify({ projectId: "prj_fixture" })),
          writeFile(join(tokens, "prj_fixture.json"), JSON.stringify({ token })),
        ]);
      }
      const environmentTokens: Partial<Record<typeof credentials, string>> = {
        both: oidcToken,
        oidc: oidcToken,
        "expired-oidc": expiredOidcToken,
        "malformed-oidc": "malformed",
      };
      const result = await collectCliExit(
        execute(process.execPath, [script, context, output, replies, requests], {
          cwd,
          timeout: 20_000,
          env: {
            PATH: process.env.PATH,
            NO_COLOR: "1",
            GITHUB_WORKSPACE: workspace,
            GITHUB_OUTPUT: input.actionsFile ? actionsName : actions,
            NODE_ENV: "production",
            AI_GATEWAY_API_KEY: ["api-key", "both"].includes(credentials)
              ? "fixture-token"
              : undefined,
            VERCEL_OIDC_TOKEN: environmentTokens[credentials],
            XDG_DATA_HOME: data,
          },
        }),
      );
      const body = await readFile(output, "utf8").catch((error: NodeJS.ErrnoException) => {
        if (error.code !== "ENOENT") throw error;
        return null;
      });
      observations.push({
        code: result.code,
        body,
        stdout: result.stdout.replace(output, "<output>"),
        diagnostic: result.stderr
          .split(/\n {4}at /)[0]
          ?.replace(/^Error: /, "")
          .replace(context, "<context>")
          .trimEnd(),
        requests: JSON.parse(await readFile(requests, "utf8")),
        actions: await readFile(actions, "utf8").then(
          (contents) => contents.replace(/ghadelimiter_[\da-f-]+/g, "<delimiter>"),
          (error: NodeJS.ErrnoException) => {
            if (error.code !== "ENOENT") throw error;
            return null;
          },
        ),
      });
    }
    return Response.json(observations);
  });
}
