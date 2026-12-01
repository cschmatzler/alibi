import { expect } from "vitest";

import { assertExactJsonModel } from "../../support/assurance/exact-json";
import { compatScenario, type ScenarioContext } from "../../support/scenario";

const repository = "better-auth/better-auth";
const github = `https://github.com/${repository}`;
const main = "better-auth";
const stripe = "@better-auth/stripe";
const i18n = "@better-auth/i18n";

function entry(rewriteKey: string, title: string, fields: Record<string, unknown> = {}) {
  return {
    id: `${rewriteKey}:${String(fields.packageName ?? main)}`,
    rewriteKey,
    title,
    changesetDescription: null,
    prNumber: null,
    author: "unknown",
    commitAuthors: [],
    domain: "core",
    packageName: main,
    changeType: "fix",
    breaking: false,
    ...fields,
  };
}

function manifest(entries: ReturnType<typeof entry>[]) {
  return {
    repository,
    version: "1.7.0",
    commitRef: "aabbccdd",
    previousTag: "v1.6.29",
    packageMetadata: {
      [main]: {
        newPackage: false,
        referenceLabel: "CHANGELOG",
        referenceUrl: `${github}/blob/aabbccdd/packages/better-auth/CHANGELOG.md`,
      },
      [stripe]: {
        newPackage: false,
        referenceLabel: "CHANGELOG",
        referenceUrl: `${github}/blob/aabbccdd/packages/stripe/CHANGELOG.md`,
      },
      [i18n]: {
        newPackage: true,
        referenceLabel: "README",
        referenceUrl: `${github}/blob/aabbccdd/packages/i18n/README.md`,
      },
    },
    entries,
  };
}

function link(number: number) {
  return `([#${number}](${github}/pull/${number}))`;
}

async function observe(
  ctx: ScenarioContext,
  cases: {
    manifest: unknown;
    rewrites: unknown;
    manifestSource?: string;
    rewritesSource?: string;
  }[],
) {
  const response = await ctx.actor().fetch(`${ctx.baseURL}/api/auth/__test/release-render`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify(cases),
  });
  expect(response.status).toBe(200);
  expect(response.headers.get("content-type")?.split(";")[0]).toBe("application/json");
  return response;
}

compatScenario(
  "release rendering preserves package order, approved actions, and deterministic Markdown",
  async (ctx) => {
    const shared = {
      prNumber: 12,
      changesetDescription: "Set `cookieMode` before deploying.",
      author: "octocat",
      commitAuthors: ["octocat", "Ada"],
      changeType: "breaking",
      breaking: true,
    };
    const input = {
      manifest: manifest([
        entry("pr-12", "Use signed cookies", { ...shared, packageName: stripe }),
        entry("pr-13", "Zebra rendering", { prNumber: 13, changeType: "feat" }),
        entry("pr-14", "Read [the guide](/docs) and notify @team", { prNumber: 14 }),
        entry("pr-15", "Correct invoice metadata", { prNumber: 15, packageName: stripe }),
        entry("pr-16", "Hidden docs update", { domain: "docs", author: "hidden" }),
        entry("pr-17", "Change `Config`\r\n\r\nNotify @team", {
          prNumber: 17,
          packageName: i18n,
          changeType: "breaking",
          breaking: true,
          changesetDescription: "Update **locale** settings.\n\n- Preserve `locale`.",
          commitAuthors: ["Zephyr", "ada"],
        }),
        entry("pr-18", "Plain www.", { prNumber: 18 }),
        entry("pr-12", "Use signed cookies", shared),
        entry("local", "Éclair rendering", { changeType: "feat" }),
      ]),
      rewrites: {
        rewrites: [
          { id: "pr-12", title: " Require signed cookies ", migration: " Set `cookieMode` now. " },
          { id: "pr-13", title: "Accelerate reports", migration: null },
          { id: "pr-14", title: "Notify &#64;team", migration: null },
          { id: "pr-15", title: "Correct invoice metadata", migration: "Use ``foreign`` now." },
          { id: "pr-17", title: "Change locale configuration", migration: "\t" },
          { id: "pr-18", title: "Plain w&#119;w.", migration: null },
        ],
      },
    };
    const body = [
      "**Blog post:** [Better Auth 1.7](https://better-auth.com/blog/1-7)",
      "",
      "> [!IMPORTANT]",
      "> **Action required**",
      ">",
      `> - Set \`cookieMode\` now. ${link(12)}`,
      `> - \`\`Change \`Config\` Notify @team\`\` ${link(17)}`,
      ">",
      ">   Update **locale** settings.",
      ">",
      ">   - Preserve `locale`.",
      "",
      "## `better-auth`",
      "",
      "### ❗ Breaking Changes",
      "",
      `- Require signed cookies ${link(12)}`,
      "",
      "### Features",
      "",
      "- Éclair rendering",
      `- Accelerate reports ${link(13)}`,
      "",
      "### Bug Fixes",
      "",
      `- \`Plain www.\` ${link(18)}`,
      `- \`Read [the guide](/docs) and notify @team\` ${link(14)}`,
      "",
      `For detailed changes, see [\`CHANGELOG\`](${github}/blob/aabbccdd/packages/better-auth/CHANGELOG.md)`,
      "",
      "## `@better-auth/stripe`",
      "",
      "### ❗ Breaking Changes",
      "",
      `- Require signed cookies ${link(12)}`,
      "",
      "### Bug Fixes",
      "",
      `- Correct invoice metadata ${link(15)}`,
      "",
      `For detailed changes, see [\`CHANGELOG\`](${github}/blob/aabbccdd/packages/stripe/CHANGELOG.md)`,
      "",
      "## `@better-auth/i18n` ✨",
      "",
      "### ❗ Breaking Changes",
      "",
      `- \`\`Change \`Config\` Notify @team\`\` ${link(17)}`,
      "",
      `For package details, see [\`README\`](${github}/blob/aabbccdd/packages/i18n/README.md)`,
      "",
      "## Contributors",
      "",
      "Thanks to everyone who contributed to this release:",
      "",
      "@Ada, @ada, @octocat, @Zephyr",
      "",
      `**Full changelog:** [\`v1.6.29...v1.7.0\`](${github}/compare/v1.6.29...v1.7.0)`,
    ].join("\n");
    const diagnostic = [
      "Using deterministic copy for pr-14: AI rewrite pr-14 title contains unsupported Markdown",
      "Using deterministic copy for pr-15: AI rewrite pr-15 migration quotes code that is not in the changeset",
      "Using deterministic copy for pr-17: Breaking AI rewrite pr-17 must have a single-line migration",
      "Using deterministic copy for pr-18: AI rewrite pr-18 title contains unsupported Markdown",
    ].join("\n");
    return assertExactJsonModel(
      [{ code: 0, body, stdout: "Wrote AI-rewritten release notes to <output>\n", diagnostic }],
      () => observe(ctx, [input]),
    );
  },
  [],
  120_000,
);

compatScenario(
  "release rendering rejects invalid artifacts before writing to disk",
  async (ctx) => {
    const base = manifest([entry("local", "Corrected defaults")]);
    const rewrite = { id: "local", title: "Corrected defaults", migration: null };
    const cases = [
      {
        manifest: base,
        rewrites: { rewrites: [{ ...rewrite, id: "unrelated" }] },
        diagnostic: "AI rewrite IDs did not match the manifest: expected local, received unrelated",
      },
      {
        manifest: base,
        rewrites: { rewrites: [rewrite, rewrite] },
        diagnostic:
          "AI rewrite IDs did not match the manifest: expected local, received local, local",
      },
      {
        manifest: base,
        rewrites: { rewrites: [{ ...rewrite, body: "Unexpected field" }] },
        diagnostic:
          'AI rewrite output must contain a valid rewrites array\n✖ Unrecognized key: "body"\n  → at rewrites[0]',
      },
      {
        manifest: base,
        rewrites: { rewrites: [{ ...rewrite, id: "__proto__" }] },
        diagnostic:
          "AI rewrite output must contain a valid rewrites array\n✖ must not be a prototype property\n  → at rewrites[0].id",
      },
      {
        manifest: base,
        rewrites: { rewrites: [{ ...rewrite, id: "" }] },
        diagnostic:
          "AI rewrite output must contain a valid rewrites array\n✖ Too small: expected string to have >=1 characters\n  → at rewrites[0].id",
      },
      {
        manifest: base,
        rewrites: null,
        diagnostic:
          "AI rewrite output must contain a valid rewrites array\n✖ Invalid input: expected object, received null",
      },
      {
        manifest: base,
        rewrites: { rewrites: [null, { title: false, extra: 1 }] },
        diagnostic: [
          "AI rewrite output must contain a valid rewrites array",
          "✖ Invalid input: expected object, received null",
          "  → at rewrites[0]",
          '✖ Unrecognized key: "extra"',
          "  → at rewrites[1]",
          "✖ Invalid input: expected string, received undefined",
          "  → at rewrites[1].id",
          "✖ Invalid input: expected string, received boolean",
          "  → at rewrites[1].title",
          "✖ Invalid input: expected string, received undefined",
          "  → at rewrites[1].migration",
        ].join("\n"),
      },
      {
        manifest: base,
        rewrites: { rewrites: Array.from({ length: 251 }, () => rewrite) },
        diagnostic:
          "AI rewrite output must contain a valid rewrites array\n✖ Too big: expected array to have <=250 items\n  → at rewrites",
      },
      {
        manifest: { ...base, version: "1.7.0+build" },
        rewrites: { rewrites: [] },
        diagnostic:
          "Invalid release manifest <manifest>\n✖ must be a strict semantic version\n  → at version",
      },
      {
        manifest: { ...base, packageMetadata: {} },
        rewrites: { rewrites: [] },
        diagnostic: "Release manifest is missing metadata for better-auth",
      },
    ];
    return assertExactJsonModel(
      cases.map(({ diagnostic }) => ({ code: 1, body: null, stdout: "", diagnostic })),
      () =>
        observe(
          ctx,
          cases.map(({ manifest, rewrites }) => ({ manifest, rewrites })),
        ),
    );
  },
  [],
  120_000,
);

compatScenario(
  "release rendering validates manifest fields and normalizes GitHub reference URLs",
  async (ctx) => {
    const base = manifest([entry("local", "Example release", { author: "fixture" })]);
    const cases = [
      {
        manifest: { ...base, repository: "owner/repo/extra", commitRef: "", entries: [] },
        diagnostic: [
          String.raw`✖ Invalid string: must match pattern /^[^/]+\/[^/]+$/`,
          "  → at repository",
          "✖ Too small: expected string to have >=1 characters",
          "  → at commitRef",
          "✖ Too small: expected array to have >=1 items",
          "  → at entries",
        ].join("\n"),
      },
      {
        manifest: {
          ...base,
          entries: [
            null,
            entry("prototype", "😀".repeat(501), {
              changesetDescription: "a".repeat(20_001),
              prNumber: -9_007_199_254_740_992,
              commitAuthors: ["", null],
              changeType: "docs",
            }),
          ],
        },
        diagnostic: [
          "✖ Invalid input: expected object, received null",
          "  → at entries[0]",
          "✖ must not be a prototype property",
          "  → at entries[1].rewriteKey",
          "✖ Too big: expected string to have <=500 characters",
          "  → at entries[1].title",
          "✖ Too big: expected string to have <=20000 characters",
          "  → at entries[1].changesetDescription",
          "✖ Too small: expected int to be >=-9007199254740991",
          "  → at entries[1].prNumber",
          "✖ Too small: expected number to be >0",
          "  → at entries[1].prNumber",
          '✖ Invalid option: expected one of "breaking"|"feat"|"fix"',
          "  → at entries[1].changeType",
          "✖ Too small: expected string to have >=1 characters",
          "  → at entries[1].commitAuthors[0]",
          "✖ Invalid input: expected string, received null",
          "  → at entries[1].commitAuthors[1]",
        ].join("\n"),
      },
      {
        manifest: {
          ...base,
          packageMetadata: {
            [stripe]: {
              newPackage: 2,
              referenceLabel: "API",
              referenceUrl: "http://example.org",
              extra: true,
            },
            2: { ...base.packageMetadata[main], referenceUrl: "invalid" },
            30: null,
            "": false,
          },
        },
        diagnostic: [
          "✖ Invalid input: expected object, received null",
          "  → at packageMetadata.30",
          '✖ Unrecognized key: "extra"',
          `  → at packageMetadata["${stripe}"]`,
          "✖ Invalid key in record",
          "  → at packageMetadata.",
          "✖ Invalid URL",
          "  → at packageMetadata.2.referenceUrl",
          "✖ Invalid input: expected boolean, received number",
          `  → at packageMetadata["${stripe}"].newPackage`,
          '✖ Invalid option: expected one of "CHANGELOG"|"README"',
          `  → at packageMetadata["${stripe}"].referenceLabel`,
          "✖ Invalid URL",
          `  → at packageMetadata["${stripe}"].referenceUrl`,
          "✖ Invalid URL",
          `  → at packageMetadata["${stripe}"].referenceUrl`,
        ].join("\n"),
      },
    ];
    const title = "😀".repeat(500);
    const sanitized = {
      ...base,
      version: "1.7.29",
      entries: [entry("local", title, { author: "fixture" })],
      packageMetadata: {
        ["__proto__"]: false,
        [main]: { ...base.packageMetadata[main], referenceUrl: " \uFEFFhttps://git\nhub.com/x  " },
      },
    };
    return assertExactJsonModel(
      [
        ...cases.map(({ diagnostic }) => ({
          code: 1,
          diagnostic: `Invalid release manifest <manifest>\n${diagnostic}`,
          body: null,
          stdout: "",
        })),
        {
          code: 0,
          diagnostic: "",
          stdout: "Wrote AI-rewritten release notes to <output>\n",
          body: [
            "## `better-auth`",
            "",
            "### Bug Fixes",
            "",
            `- ${title}`,
            "",
            "For detailed changes, see [`CHANGELOG`](https://github.com/x)",
            "",
            "## Contributors",
            "",
            "Thanks to everyone who contributed to this release:",
            "",
            "@fixture",
            "",
            `**Full changelog:** [\`v1.6.29...v1.7.29\`](${github}/compare/v1.6.29...v1.7.29)`,
          ].join("\n"),
        },
      ],
      () =>
        observe(
          ctx,
          [...cases.map(({ manifest }) => manifest), sanitized].map((manifest) => ({
            manifest,
            rewrites: { rewrites: [] },
          })),
        ),
    );
  },
  [],
  120_000,
);

compatScenario(
  "release JSON syntax failures preserve Node diagnostics and leave output absent",
  async (ctx) => {
    const inputs = [
      ["", "Unexpected end of JSON input"],
      ["{", "Expected property name or '}' in JSON at position 1 (line 1 column 2)"],
      ['{"x":1,}', "Expected double-quoted property name in JSON at position 7 (line 1 column 8)"],
      [
        '{"é😶":\r\n"A",false}',
        "Expected double-quoted property name in JSON at position 13 (line 2 column 5)",
      ],
      ["-01", "Unexpected number in JSON at position 2 (line 1 column 3)"],
      ["1e-", "Exponent part is missing a number in JSON at position 3 (line 1 column 4)"],
      ['"\\u00z0"', "Bad Unicode escape in JSON at position 5 (line 1 column 6)"],
      ["undefined", '"undefined" is not valid JSON'],
      ["😶", "Unexpected token '�', \"😶\" is not valid JSON"],
      [
        '[true, "html", X, false, "long enough"]',
        'Unexpected token \'X\', ...", "html", X, false, "... is not valid JSON',
      ],
    ] as const;
    const cases = inputs.map(([source], index) => ({
      manifest: manifest([entry("local", "Release fixture")]),
      rewrites: { rewrites: [] },
      ...(index % 2 === 0 ? { manifestSource: source } : { rewritesSource: source }),
    }));
    const failure = (message: string) => ({
      code: 1,
      body: null,
      stdout: "",
      diagnostic: `SyntaxError: ${message}`,
    });
    const observed = await assertExactJsonModel(
      inputs.map(([, message]) => failure(message)),
      () => observe(ctx, cases),
    );
    const commentSources = [inputs[2], inputs[6]] as const;
    const comments = await assertExactJsonModel(
      commentSources.map(([, message]) => failure(message)),
      async () => {
        const response = await ctx.actor().fetch(`${ctx.baseURL}/api/auth/__test/release-comment`, {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify(
            commentSources.map(([source]) => ({
              mode: "wrap",
              source: "raw",
              version: "1.7.29",
              head: "a".repeat(40),
              text: "Release notes",
              fallbacksSource: source,
            })),
          ),
        });
        expect(response.status).toBe(200);
        return response;
      },
    );
    return { observed, comments };
  },
  [],
  120_000,
);

compatScenario(
  "release rendering validates deeply nested JSON and preserves duplicate property order",
  async (ctx) => {
    const valid = { ...manifest([entry("deep", "Preserve release notes")]), version: "1.7.29" };
    const encoded = JSON.stringify(valid);
    const rewrites = { rewrites: [] };
    const nested = (depth: number, inner: string) => "[".repeat(depth) + inner + "]".repeat(depth);
    const rejected = (diagnostic: string) => ({ code: 1, body: null, stdout: "", diagnostic });
    const cases = [
      { manifest: valid, rewrites, manifestSource: nested(8192, "null") },
      {
        manifest: valid,
        rewrites,
        manifestSource: encoded.replace(/}$/, `,"ignored":${nested(8192, "{}")}}`),
      },
      {
        manifest: valid,
        rewrites,
        manifestSource: `{"entries":${nested(8192, "{}")},${encoded.slice(1)}`,
      },
      { manifest: valid, rewrites, manifestSource: nested(8000, '{"é😶":\r\n1e-}') },
      { manifest: valid, rewrites, manifestSource: nested(28_000, "[]") + " true" },
      { manifest: valid, rewrites, rewritesSource: nested(10_000, '"\\u00z0"') },
      { manifest: valid, rewrites, rewritesSource: `{"rewrites":[${nested(8192, "null")}]}` },
    ];
    return assertExactJsonModel(
      [
        rejected(
          "Invalid release manifest <manifest>\n✖ Invalid input: expected object, received array",
        ),
        rejected('Invalid release manifest <manifest>\n✖ Unrecognized key: "ignored"'),
        {
          code: 0,
          diagnostic: "",
          stdout: "Wrote AI-rewritten release notes to <output>\n",
          body: [
            "## `better-auth`",
            "",
            "### Bug Fixes",
            "",
            "- Preserve release notes",
            "",
            `For detailed changes, see [\`CHANGELOG\`](${github}/blob/aabbccdd/packages/better-auth/CHANGELOG.md)`,
            "",
            `**Full changelog:** [\`v1.6.29...v1.7.29\`](${github}/compare/v1.6.29...v1.7.29)`,
          ].join("\n"),
        },
        rejected(
          "SyntaxError: Exponent part is missing a number in JSON at position 8012 (line 2 column 4)",
        ),
        rejected(
          "SyntaxError: Unexpected non-whitespace character after JSON at position 56003 (line 1 column 56004)",
        ),
        rejected("SyntaxError: Bad Unicode escape in JSON at position 10005 (line 1 column 10006)"),
        rejected(
          "AI rewrite output must contain a valid rewrites array\n✖ Invalid input: expected object, received array\n  → at rewrites[0]",
        ),
      ],
      () => observe(ctx, cases),
    );
  },
  [],
  120_000,
);
