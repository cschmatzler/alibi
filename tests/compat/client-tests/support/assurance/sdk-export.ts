import { z } from "zod";

export const createAuthClientWitness = {
  scenario: "sign out after sign-in invalidates session",
  file: "tests/core/auth/signout.test.ts",
  specifier: "better-auth/client",
  source: "npm:better-auth/dist/client/index.mjs",
  id: "npm:better-auth/dist/client/index.mjs#export:731:747:createAuthClient",
  bindingSource: "npm:better-auth/dist/client/vanilla.mjs",
  binding: "npm:better-auth/dist/client/vanilla.mjs#export:721:737:createAuthClient",
  invocation: "npm:better-auth/dist/client/vanilla.mjs#function:0",
  requests: [
    ["POST", "/api/auth/sign-up/email", 200],
    ["GET", "/api/auth/get-session", 200],
    ["POST", "/api/auth/sign-out", 200],
    ["GET", "/api/auth/get-session", 200],
  ],
} as const;

const sha256 = z.string().regex(/^[0-9a-f]{64}$/);
export const sdkExportReceiptSchema = z
  .object({
    id: z.string().min(1),
    sourceSha256: sha256,
    binding: z.string().min(1),
    bindingSha256: sha256,
    requests: z.array(z.tuple([z.string(), z.string(), z.number().int()])),
  })
  .strict();
export type SdkExportReceipt = z.infer<typeof sdkExportReceiptSchema>;
