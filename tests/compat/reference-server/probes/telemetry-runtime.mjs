const input = JSON.parse(process.argv[2]);
if (Object.hasOwn(input, "userAgent")) {
  Object.defineProperty(globalThis.navigator, "userAgent", { value: input.userAgent });
}
if (Object.hasOwn(input, "deno")) {
  globalThis.Deno = input.deno === null ? undefined : { version: { deno: input.deno } };
}
if (Object.hasOwn(input, "bun")) {
  globalThis.Bun = input.bun === null ? undefined : { version: input.bun };
}
const { createTelemetry } = await import("@better-auth/telemetry");
const fallback = new URL("../node_modules/@better-auth/telemetry/dist/index.mjs", import.meta.url);
const { createTelemetry: createFallbackTelemetry } = await import(fallback);
Object.defineProperty(process.versions, "node", { value: input.nodeVersion });

async function detect(create) {
  let value;
  await create(
    { telemetry: { enabled: true } },
    {
      skipTestCheck: true,
      async customTrack(event) {
        if (event.type === "init") value = event.payload.runtime;
      },
    },
  );
  if (!value) throw new Error("Missing telemetry runtime");
  return value;
}
console.log(
  JSON.stringify({
    node: await detect(createTelemetry),
    default: await detect(createFallbackTelemetry),
  }),
);
