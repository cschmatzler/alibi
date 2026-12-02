import {
  formatEnvelope,
  parseEnvelope,
  symmetricDecodeJWT,
  symmetricDecrypt,
  symmetricEncodeJWT,
  symmetricEncrypt,
} from "better-auth/crypto";

export type Entry = { version: string | number; value: string };
export type Config = { keys: Map<number, string>; currentVersion: number; legacySecret?: string };
type WireKey = string | { keys: [number, string][]; currentVersion: number; legacySecret?: string };
export type StaticProbe =
  | { operation: "parseEnv"; value?: string }
  | { operation: "validate"; entries: Entry[] }
  | { operation: "build"; entries: Entry[]; legacy: string }
  | { operation: "parseEnvelope"; value: string }
  | { operation: "formatEnvelope"; version: number; ciphertext: string };
export type CipherProbe =
  | { operation: "encrypt" | "decrypt"; key: WireKey; data: string }
  | {
      operation: "encryptJwe";
      key: WireKey;
      payload: Record<string, unknown>;
      salt: string;
      expiresIn: number;
    }
  | { operation: "decryptJwe"; key: WireKey; data: string; salt: string };

type StaticObservation =
  | string
  | Entry[]
  | { version: number; ciphertext: string }
  | { currentVersion: number; keys: [number, string][]; legacySecret: string | null }
  | { error: string }
  | null;

type SecretUtilities = {
  parseSecretsEnv(value?: string): Entry[] | null;
  validateSecretsArray(entries: Entry[], logger: { warn(): void }): void;
  buildSecretConfig(entries: Entry[], legacy: string): Config;
};

export async function publishedSecretUtilities() {
  const entry = import.meta.resolve("better-auth");
  const url = new URL("./context/secret-utils.mjs", entry).href;
  const { parseSecretsEnv, validateSecretsArray, buildSecretConfig } = (await import(
    /* @vite-ignore */ url
  )) as SecretUtilities;
  return (probe: StaticProbe): StaticObservation => {
    try {
      switch (probe.operation) {
        case "parseEnv":
          return parseSecretsEnv(probe.value);
        case "validate":
          validateSecretsArray(probe.entries, { warn() {} });
          return null;
        case "build": {
          const secret = buildSecretConfig(probe.entries, probe.legacy);
          return { ...secret, keys: [...secret.keys], legacySecret: secret.legacySecret ?? null };
        }
        case "parseEnvelope":
          return parseEnvelope(probe.value);
        case "formatEnvelope":
          return formatEnvelope(probe.version, probe.ciphertext);
      }
    } catch (error) {
      return { error: (error as Error).message };
    }
  };
}

export function publishedCipherKey(key: WireKey): string | Config {
  return typeof key === "string" ? key : { ...key, keys: new Map(key.keys) };
}

export async function publishedCipher(probe: CipherProbe) {
  const key = publishedCipherKey(probe.key);
  try {
    switch (probe.operation) {
      case "encrypt":
        return await symmetricEncrypt({ key, data: probe.data });
      case "decrypt":
        return await symmetricDecrypt({ key, data: probe.data });
      case "encryptJwe":
        return await symmetricEncodeJWT(probe.payload, key, probe.salt, probe.expiresIn);
      case "decryptJwe":
        return await symmetricDecodeJWT(probe.data, key, probe.salt);
    }
  } catch (error) {
    return { error: (error as Error).message };
  }
}

let published: ReturnType<typeof publishedSecretUtilities> | undefined;
export async function secretRotation(request: Request) {
  const values = (await request.json()) as (StaticProbe | CipherProbe)[];
  const utilities = await (published ??= publishedSecretUtilities());
  return Response.json(
    await Promise.all(
      values.map((value) => ("key" in value ? publishedCipher(value) : utilities(value))),
    ),
  );
}
