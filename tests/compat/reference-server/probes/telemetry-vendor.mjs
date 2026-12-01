const { env, workerd } = JSON.parse(process.argv[2]);
Object.assign(process.env, env);
if (workerd) {
  Object.defineProperty(globalThis.navigator, "userAgent", { value: "Cloudflare-Workers" });
}

const { createTelemetry } = await import("@better-auth/telemetry");
let detected;
await createTelemetry(
  { telemetry: { enabled: true } },
  {
    skipTestCheck: true,
    async customTrack(event) {
      if (event.type === "init") detected = event.payload.systemInfo.deploymentVendor;
    },
  },
);
if (detected === undefined) throw new Error("Missing telemetry deployment vendor");
console.log(JSON.stringify(detected));
