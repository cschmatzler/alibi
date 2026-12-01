const input = JSON.parse(process.argv[2]);
if (input.portable) {
  Object.assign(process.env, input.env);
  if (input.workerd) {
    Object.defineProperty(globalThis.navigator, "userAgent", { value: "Cloudflare-Workers" });
  }
}
const entry = input.portable
  ? new URL("../node_modules/@better-auth/telemetry/dist/index.mjs", import.meta.url)
  : "@better-auth/telemetry";
const { createTelemetry } = await import(entry);
let observed;
await createTelemetry(
  { telemetry: { enabled: true } },
  {
    skipTestCheck: true,
    async customTrack(event) {
      if (event.type === "init") observed = event.payload.systemInfo;
    },
  },
);
if (!observed) throw new Error("Missing system telemetry");
if (!input.portable) {
  const { deploymentVendor: _vendor, cpuSpeed, ...system } = observed;
  observed = { ...system, hasCpuSpeed: Number.isSafeInteger(cpuSpeed) && cpuSpeed >= 0 };
}
console.log(JSON.stringify(observed));
