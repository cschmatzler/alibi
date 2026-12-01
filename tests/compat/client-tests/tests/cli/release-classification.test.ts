import { expect } from "vitest";
import { z } from "zod";

import { assertExactJsonModel } from "../../support/assurance/exact-json";
import { compatScenario } from "../../support/scenario";

const domainOrder = [
  "core",
  "database",
  "oauth",
  "credentials",
  "identity",
  "organization",
  "security",
  "enterprise",
  "payments",
  "platform",
  "devtools",
];
const cases = [
  [
    { type: "feat", scope: "sso", branch: "v1.6.x" },
    ["enterprise", "@better-auth/sso", "minor", "feat", true],
  ],
  [
    { type: "fix", scope: "expo", branch: "v1.6.30" },
    ["platform", "@better-auth/expo", "patch", "fix", false],
  ],
  [
    { type: "docs", scope: "session", branch: "v1.4.x-staging" },
    ["core", "better-auth", "skip", "fix", false],
  ],
  [
    { type: "fix", scope: "prisma-adapter", breaking: true },
    ["database", "@better-auth/prisma-adapter", "minor", "breaking", false],
  ],
  [
    { type: "chore", scope: "cli", branch: "release/1.6" },
    ["devtools", "auth", "skip", "fix", false],
  ],
  [
    { type: "perf", files: ["packages/expo/src/index.ts"] },
    ["platform", "@better-auth/expo", "patch", "fix", false],
  ],
  [
    { type: "refactor", files: ["packages/sso/src/index.ts"] },
    ["enterprise", "@better-auth/sso", "patch", "fix", false],
  ],
  [
    { type: "fix", files: ["packages/better-auth/src/db/index.ts"] },
    ["database", "better-auth", "patch", "fix", false],
  ],
  [
    { type: "docs", files: ["docs/content/docs/index.mdx"] },
    ["docs", "better-auth", "skip", "fix", false],
  ],
  [
    { type: "fix", files: ["packages/better-auth/src/index.ts", "packages/expo/src/index.ts"] },
    ["core", "@better-auth/expo", "patch", "fix", false],
  ],
  [
    { type: "fix", files: ["packages/expo/src/index.ts", "packages/better-auth/src/index.ts"] },
    ["platform", "@better-auth/expo", "patch", "fix", false],
  ],
  [
    {
      type: "fix",
      files: [
        "packages/expo/src/index.ts",
        "packages/stripe/src/index.ts",
        "packages/sso/src/index.ts",
      ],
    },
    ["core", "@better-auth/expo", "patch", "fix", false],
  ],
  [
    { type: "unknown", scope: "telemetry", branch: "v01.007.x" },
    ["devtools", "better-auth", "patch", "fix", true],
  ],
  [
    { type: "unknown", files: ["packages/telemetry/src/index.ts"] },
    ["devtools", "@better-auth/telemetry", "patch", "fix", false],
  ],
  [
    { type: "ci", files: ["README.md"], branch: "v1.6.x\n" },
    ["devops", "better-auth", "skip", "fix", false],
  ],
] as const;

compatScenario(
  "release classification preserves scope, path precedence, bumps and maintenance branches",
  async (ctx) => {
    const expected = cases.map(([, [domain, packageName, bump, changeType, maintenance]]) => ({
      domain,
      package: packageName,
      bump,
      changeType,
      maintenance,
      filtered: domain === "docs" || domain === "devops",
      domainOrder,
    }));
    return assertExactJsonModel(expected, async () => {
      const response = await ctx
        .actor()
        .fetch(`${ctx.baseURL}/api/auth/__test/release-classification`, {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify(cases.map(([change]) => change)),
        });
      expect(response.status).toBe(200);
      expect(response.headers.get("content-type")?.split(";")[0]).toBe("application/json");
      return response;
    });
  },
  [],
  120_000,
);

compatScenario(
  "release header parsing preserves conventional syntax and breaking notes",
  async (ctx) => {
    const { default: messages } = await import("../../../fixtures/release-conventional-headers.json");
    return assertExactJsonModel(
      z.json().parse(messages.map(({ expected }) => expected)),
      async () => {
        const response = await ctx
          .actor()
          .fetch(`${ctx.baseURL}/api/auth/__test/release-conventional-header`, {
            method: "POST",
            headers: { "content-type": "application/json" },
            body: JSON.stringify(messages.map(({ message }) => message)),
          });
        expect(response.status).toBe(200);
        expect(response.headers.get("content-type")?.split(";")[0]).toBe("application/json");
        return response;
      },
    );
  },
  [],
  120_000,
);
