import { createRequire } from "node:module";
import { pathToFileURL } from "node:url";

import { beforeAll, expect } from "vitest";

import { pinnedPureTests } from "../../../support/assurance/upstream-tests";
import { compatScenario } from "../../../support/scenario";

const clientId = "https://cimd-client.example/metadata";
const baseDocument = { client_id: clientId, client_name: "Example App" };
const mcp = { metadataProfile: "mcp-2026-07-28" };

const valid = {
  ...baseDocument,
  redirect_uris: [
    "https://cimd-other.example/oauth/callback",
    "http://127.0.0.1:3030/callback",
    "com.example.app:/callback",
    "desktop://example.app/oauth/callback",
  ],
  post_logout_redirect_uris: ["com.example.app:/end-session", "http://localhost:3030/signed-out"],
  logo_uri: "https://images.example/app.png",
  ignored_extension: { custom: "discarded" },
};

const invalidDocuments = [
  [null, "metadata document is not a JSON object"],
  [[], "metadata document: Invalid input: expected object, received array"],
  [{}, "client_id: Invalid input: expected string, received undefined"],
  [{ ...baseDocument, client_name: " " }, "client_name: client_name cannot be empty"],
  [
    { ...baseDocument, clientSecret: "secret" },
    'metadata document MUST NOT contain "clientSecret"',
  ],
  [{ ...baseDocument, client_secret: null }, 'metadata document MUST NOT contain "client_secret"'],
  [
    { ...baseDocument, redirect_uris: [] },
    "redirect_uris: Too small: expected array to have >=1 items",
  ],
  [
    { ...baseDocument, redirect_uris: ["javascript:alert(1)"] },
    "redirect_uris.0: URL cannot use javascript:, data:, or vbscript: scheme",
  ],
  [
    { ...baseDocument, client_id: clientId.toUpperCase() },
    `client_id "${clientId.toUpperCase()}" does not match the metadata document URL`,
  ],
  [
    { ...baseDocument, backchannel_logout_session_required: false },
    'metadata document MUST NOT contain "backchannel_logout_session_required"',
  ],
  [
    { ...baseDocument, token_endpoint_auth_method: "client_secret_jwt" },
    'symmetric auth method "client_secret_jwt" is prohibited for Client ID Metadata Document clients',
  ],
  [
    { ...baseDocument, token_endpoint_auth_method: "private_key_jwt" },
    "private_key_jwt requires either jwks or jwks_uri in the metadata document",
  ],
  [
    { ...baseDocument, jwks: { keys: [{ kty: "oct", k: "secret" }] } },
    "jwks must contain only structurally valid public keys",
  ],
  [
    { ...baseDocument, jwks_uri: "https://user:pass@cimd-client.example/jwks" },
    "jwks_uri must not contain credentials",
  ],
  [
    { ...baseDocument, jwks_uri: "https://cimd-client.example/jwks#" },
    "jwks_uri must not contain a fragment",
  ],
  [
    { ...baseDocument, redirect_uris: ["custom://bare.authority"] },
    "redirect_uris must be a non-empty array of absolute HTTP(S) or private-use URIs",
  ],
  [
    { ...baseDocument, client_uri: "https://localhost/profile" },
    "client_uri must not point to a private or reserved address",
  ],
  [
    { ...baseDocument, post_logout_redirect_uris: ["https://foreign.example/logout"] },
    'post_logout_redirect_uris value "https://foreign.example/logout" must have the same origin as client_id (https://cimd-client.example)',
  ],
] as const;

compatScenario("CIMD validates public client identifiers and metadata documents", async (ctx) => {
  const fetch = ctx.actor("cimd").fetch;
  const observed: unknown[] = [];
  const validate = async (id: string, document: unknown, options?: Record<string, unknown>) => {
    const response = await fetch(`${ctx.baseURL}/__test/cimd/validate`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ clientId: id, document, options }),
    });
    expect(response.status).toBe(200);
    const result = (await response.json()) as {
      candidate: boolean;
      urlError: string | null;
      document: {
        valid: boolean;
        error?: string;
        metadata?: Record<string, unknown>;
        warnings?: string[];
      };
    };
    observed.push(result);
    return result;
  };

  const published = await validate(clientId, valid, mcp);
  expect(published).toMatchObject({ urlError: null, candidate: true, document: { valid: true } });
  expect(published.document.metadata).not.toHaveProperty("ignored_extension");
  expect(published.document.metadata?.token_endpoint_auth_method).toBe("none");
  expect((await validate(clientId, { client_id: clientId }, mcp)).document.error).toBe(
    "client_name must be a non-empty string",
  );
  expect((await validate(clientId, baseDocument, mcp)).document.error).toContain(
    "redirect_uris must be",
  );
  expect((await validate(clientId, baseDocument)).document.valid).toBe(true);
  for (const [document, error] of invalidDocuments) {
    expect((await validate(clientId, document)).document).toEqual({ valid: false, error });
  }
  const mixed = await validate(clientId, {
    ...valid,
    grant_types: [" authorization_code "],
    token_endpoint_auth_method: " private_key_jwt ",
    jwks_uri: "https://cimd-client.example/keys",
  });
  expect(mixed.document.metadata).toMatchObject({
    grant_types: ["authorization_code"],
    token_endpoint_auth_method: "private_key_jwt",
  });
  const root = "https://cimd-client.example/?name=test";
  expect((await validate(root, { client_id: root })).document.warnings).toEqual([
    "client_id URL path / is NOT RECOMMENDED (§3)",
    "client_id URL SHOULD NOT contain a query string (§3)",
  ]);
  expect(
    (await validate(clientId, valid, { originBoundFields: ["redirect_uris"] })).document.error,
  ).toContain("must have the same origin as client_id");
  expect(
    (
      await validate(
        clientId,
        {
          ...baseDocument,
          post_logout_redirect_uris: ["https://foreign.example/logout"],
        },
        { originBoundFields: [] },
      )
    ).document.valid,
  ).toBe(true);

  const invalidUrls = [
    ["https://cimd-client.example", "client_id URL MUST contain an explicit path component"],
    ["https://cimd-client.example/a/%2E%2E/name", "client_id URL MUST NOT contain dot segments"],
    ["https://cimd-client.example/a#", "client_id URL MUST NOT contain a fragment"],
    ["https:cimd-client.example/a", "client_id URL MUST use an explicit HTTPS authority form"],
    ["https://127.0.0.1/a", "client_id URL must not target a private or reserved address"],
    ["https://[2001:db8::1]/a", "client_id URL must not target a private or reserved address"],
    ["https://user@cimd-client.example/a", "client_id URL MUST NOT contain credentials"],
    ["http://cimd-client.example/a", "client_id URL must use HTTPS"],
  ] as const;
  for (const [id, error] of invalidUrls) {
    expect((await validate(id, { client_id: id })).urlError).toBe(error);
  }
  return observed;
});

type DocumentResult = {
  valid: boolean;
  metadata?: Record<string, unknown>;
  warnings?: string[];
  error?: string;
};

type ValidationInput = { clientId: string; document: unknown; options?: unknown };
type ValidationResult = { candidate: boolean; urlError: string | null; document: DocumentResult };

const upstream = await pinnedPureTests(
  "packages/cimd/src/validate-metadata-document.test.ts",
  "f841cef01dcb83f64ea8cbdd0d244ae3d75d8b201fed892162b685bfc924230c",
  {
    "./validate-metadata-document": [
      "isCimdClientIdUrlCandidate",
      "validateClientIdUrl",
      "validateCimdMetadata",
    ],
  },
  ["validMetadata"],
);

const pending = new Map<string, ValidationInput>();

function validationBindings(observe: (input: ValidationInput) => ValidationResult) {
  return {
    expect,
    isCimdClientIdUrlCandidate: (clientId: string) =>
      observe({ clientId, document: null }).candidate,
    validateClientIdUrl: (clientId: string) => observe({ clientId, document: null }).urlError,
    validateCimdMetadata: (clientId: string, document: unknown, options?: unknown) =>
      observe({ clientId, document, options }).document,
  };
}

beforeAll(async () => {
  const reference = createRequire(
    new URL("../../../../reference-server/package.json", import.meta.url),
  );
  const moduleUrl = pathToFileURL(reference.resolve("@better-auth/cimd")).href;
  const published = (await import(/* @vite-ignore */ moduleUrl)) as {
    isCimdClientIdUrlCandidate: (clientId: string) => boolean;
    validateClientIdUrl: (clientId: string) => string | null;
    validateCimdMetadata: (
      clientId: string,
      document: unknown,
      options?: unknown,
    ) => DocumentResult;
  };
  upstream.run(
    validationBindings((input) => {
      const { clientId, document, options } = input;
      pending.set(JSON.stringify(input), input);
      return {
        candidate: published.isCimdClientIdUrlCandidate(clientId),
        urlError: published.validateClientIdUrl(clientId),
        document: published.validateCimdMetadata(clientId, document, options),
      };
    }),
    { record: false },
  );
});

compatScenario(
  "the pinned CIMD URL and metadata assertions pass for both runtimes",
  async (ctx) => {
    const response = await ctx.rawRequest({
      path: "/__test/cimd/validate",
      method: "POST",
      json: [...pending.values()],
    });
    expect(response.status).toBe(200);
    const observed = response.body as ValidationResult[];
    expect(observed).toHaveLength(pending.size);
    const evidence = new Map([...pending.keys()].map((key, index) => [key, observed[index]!]));
    upstream.run(
      validationBindings((input) => {
        const result = evidence.get(JSON.stringify(input));
        if (!result) throw new Error("Missing batched CIMD observation");
        return result;
      }),
    );
    return observed;
  },
);
