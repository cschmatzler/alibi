import { beforeAll, expect } from "vitest";

import {
  type CipherProbe,
  type Config,
  type Entry,
  type StaticProbe,
  publishedCipher,
  publishedSecretUtilities,
} from "../../../../reference-server/fixtures/secret-rotation";
import { assertExactJsonModel } from "../../../support/assurance/exact-json";
import { pinnedPureTests } from "../../../support/assurance/upstream-tests";
import { compatScenario } from "../../../support/scenario";

const suite = await pinnedPureTests(
  "packages/better-auth/src/crypto/secret-rotation.test.ts",
  "474daab13f7fffb24356f28fb4e868fac0dda6fcb93b33e1ff0f0fa01d9c229d",
  {
    "../context/secret-utils": ["buildSecretConfig", "parseSecretsEnv", "validateSecretsArray"],
    "./index": ["formatEnvelope", "parseEnvelope", "symmetricDecrypt", "symmetricEncrypt"],
    "./jwt": ["symmetricDecodeJWT", "symmetricEncodeJWT"],
  },
);

type StaticObservation = ReturnType<Awaited<ReturnType<typeof publishedSecretUtilities>>>;
const staticCases = new Map<string, { probe: StaticProbe; expected: StaticObservation }>();

function wireKey(key: string | Config) {
  return typeof key === "string" ? key : { ...key, keys: [...key.keys] };
}

function unwrap(result: unknown) {
  if (result && typeof result === "object" && "error" in result) {
    throw new Error(String(result.error));
  }
  return result;
}

function bindings(
  observe: (probe: StaticProbe) => unknown,
  cipher: (probe: CipherProbe) => Promise<unknown>,
) {
  return {
    expect,
    parseSecretsEnv: (value?: string) => unwrap(observe({ operation: "parseEnv", value })),
    validateSecretsArray: (entries: Entry[]) => unwrap(observe({ operation: "validate", entries })),
    buildSecretConfig(entries: Entry[], legacy: string) {
      const config = unwrap(observe({ operation: "build", entries, legacy })) as {
        keys: [number, string][];
        currentVersion: number;
        legacySecret: string | null;
      };
      return {
        ...config,
        keys: new Map(config.keys),
        legacySecret: config.legacySecret ?? undefined,
      };
    },
    parseEnvelope: (value: string) => unwrap(observe({ operation: "parseEnvelope", value })),
    formatEnvelope: (version: number, ciphertext: string) =>
      unwrap(observe({ operation: "formatEnvelope", version, ciphertext })),
    symmetricEncrypt: async ({ key, data }: { key: string | Config; data: string }) =>
      unwrap(await cipher({ operation: "encrypt", key: wireKey(key), data })),
    symmetricDecrypt: async ({ key, data }: { key: string | Config; data: string }) =>
      unwrap(await cipher({ operation: "decrypt", key: wireKey(key), data })),
    symmetricEncodeJWT: async (
      payload: Record<string, unknown>,
      key: string | Config,
      salt: string,
      expiresIn = 3600,
    ) =>
      unwrap(
        await cipher({ operation: "encryptJwe", key: wireKey(key), payload, salt, expiresIn }),
      ),
    symmetricDecodeJWT: async (data: string, key: string | Config, salt: string) =>
      unwrap(await cipher({ operation: "decryptJwe", key: wireKey(key), data, salt })),
  };
}

const prior = "prior-persistence-key-for-rotation-fixture";
const current = "current-persistence-key-for-rotation-fixture";
const purpose = "rotation-fixture";
const plaintext = "legacy persisted OAuth token";
const keys = { keys: [[2, current]], currentVersion: 2, legacySecret: prior } satisfies Extract<
  CipherProbe["key"],
  object
>;
let upstreamLegacyCiphertext: string;
let upstreamLegacyJwe: string;

beforeAll(async () => {
  const published = await publishedSecretUtilities();
  const collect = (probe: StaticProbe) => {
    const expected = published(probe);
    staticCases.set(JSON.stringify(probe), { probe, expected });
    return expected;
  };
  collect({ operation: "parseEnv", value: "0:zero-version, 1:literal:with:colons" });
  collect({ operation: "parseEnvelope", value: "$ba$0$ciphertext" });
  collect({ operation: "parseEnvelope", value: "$ba$1" });
  await suite.runAsync(bindings(collect, publishedCipher), { record: false });
  const encrypted = await publishedCipher({ operation: "encrypt", key: prior, data: plaintext });
  const jwe = await publishedCipher({
    operation: "encryptJwe",
    key: prior,
    payload: { purpose },
    salt: purpose,
    expiresIn: 3600,
  });
  if (typeof encrypted !== "string" || typeof jwe !== "string") {
    throw new Error("The published runtime did not produce both legacy ciphertexts");
  }
  upstreamLegacyCiphertext = encrypted;
  upstreamLegacyJwe = jwe;
});

compatScenario(
  "the pinned managed-secret and crypto rotation assertions pass for both runtimes",
  async (ctx) => {
    const send = async (probes: (StaticProbe | CipherProbe)[], actor = ctx.actor()) => {
      const response = await actor.fetch("/api/auth/__test/secret-rotation", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify(probes),
      });
      expect(response.status).toBe(200);
      return response;
    };
    const cases = [...staticCases.values()];
    const observations = (await assertExactJsonModel(
      cases.map(({ expected }) => expected),
      () => send(cases.map(({ probe }) => probe)),
    )) as StaticObservation[];
    const byInput = new Map(
      [...staticCases.keys()].map((key, index) => [key, observations[index]]),
    );
    const cipher = async (probe: CipherProbe) => {
      const started = Math.floor(Date.now() / 1000);
      const response = await send([probe], ctx.actor(`secret-rotation-${probe.operation}`));
      const [observed] = (await response.json()) as unknown[];
      if (probe.operation === "encrypt") {
        expect(typeof observed).toBe("string");
        const prefix = typeof probe.key === "string" ? "" : `$ba$${probe.key.currentVersion}$`;
        expect(String(observed).startsWith(prefix)).toBe(true);
        expect(
          await publishedCipher({ operation: "decrypt", key: probe.key, data: String(observed) }),
        ).toBe(probe.data.replace(/^\uFEFF/, ""));
      } else if (probe.operation === "encryptJwe") {
        expect(typeof observed).toBe("string");
        const decoded = (await publishedCipher({
          operation: "decryptJwe",
          key: probe.key,
          data: String(observed),
          salt: probe.salt,
        })) as { iat: number; exp: number; jti: string };
        expect(decoded).toEqual({
          ...probe.payload,
          iat: expect.any(Number),
          exp: expect.any(Number),
          jti: expect.stringMatching(
            /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i,
          ),
        });
        expect(decoded.iat).toBeGreaterThanOrEqual(started);
        expect(decoded.iat).toBeLessThanOrEqual(Math.floor(Date.now() / 1000));
        expect(decoded.exp - decoded.iat).toBe(probe.expiresIn);
      }
      return observed;
    };
    await suite.runAsync(
      bindings((probe) => {
        const key = JSON.stringify(probe);
        if (!byInput.has(key)) throw new Error("Missing batched secret rotation observation");
        return byInput.get(key);
      }, cipher),
    );
    expect(await cipher({ operation: "decrypt", key: keys, data: upstreamLegacyCiphertext })).toBe(
      plaintext,
    );
    expect(
      await cipher({ operation: "decryptJwe", key: keys, data: upstreamLegacyJwe, salt: purpose }),
    ).toHaveProperty("purpose", purpose);
    const versioned = await cipher({ operation: "encrypt", key: keys, data: plaintext });
    expect(versioned).toMatch(/^\$ba\$2\$/);
    expect(
      await publishedCipher({ operation: "decrypt", key: keys, data: String(versioned) }),
    ).toBe(plaintext);
    const bomCiphertext = await cipher({
      operation: "encrypt",
      key: keys,
      data: `\uFEFF${plaintext}`,
    });
    expect(await cipher({ operation: "decrypt", key: keys, data: String(bomCiphertext) })).toBe(
      plaintext,
    );
    return observations;
  },
);
