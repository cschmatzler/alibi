import { createTelemetry } from "@better-auth/telemetry";

const base = "https://explicit.telemetry-parity.test";
async function identify(baseURL) {
  let anonymousId;
  const telemetry = await createTelemetry(
    { baseURL, telemetry: { enabled: true } },
    {
      skipTestCheck: true,
      async customTrack(event) {
        if (event.type === "probe") anonymousId = event.anonymousId;
      },
    },
  );
  await telemetry.publish({ type: "probe", payload: {} });
  if (!anonymousId) throw new Error("Missing telemetry project ID");
  return anonymousId;
}

const mode = process.argv[2];
let result;
switch (mode) {
  case "concurrent": {
    const [first, second] = await Promise.all([
      identify(base),
      identify("https://parallel.telemetry-parity.test"),
    ]);
    const later = await identify("https://later.telemetry-parity.test");
    result = { first, second, reusedSettledId: later === first || later === second };
    break;
  }
  case "named":
    result = { id: await identify(undefined) };
    break;
  case "url":
    result = { id: await identify(base) };
    break;
  case "random": {
    const id = await identify(undefined);
    result = {
      alphanumeric32: /^[a-zA-Z0-9]{32}$/.test(id),
      reused: id === (await identify(base)),
    };
    break;
  }
  default:
    throw new Error("Unknown telemetry project probe");
}
console.log(JSON.stringify(result));
