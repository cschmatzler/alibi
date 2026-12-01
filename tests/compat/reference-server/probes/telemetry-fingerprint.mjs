const [context] = process.argv.slice(2);
Object.assign(process.env, JSON.parse(context));
const { createTelemetry } = await import("@better-auth/telemetry");
let detected;
await createTelemetry(
  { telemetry: { enabled: true } },
  {
    skipTestCheck: true,
    async customTrack(event) {
      if (event.type === "init") {
        const { environment, packageManager, database, framework } = event.payload;
        detected = { environment, packageManager, database, framework };
      }
    },
  },
);
if (!detected) throw new Error("Missing telemetry project fingerprint");
console.log(JSON.stringify(detected));
