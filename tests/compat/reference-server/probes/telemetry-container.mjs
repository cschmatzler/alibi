import fs from "node:fs";
import os from "node:os";

const input = JSON.parse(process.argv[2]);
const stat = fs.statSync;
const read = fs.readFileSync;
function missing(path) {
  throw Object.assign(new Error(`Fixture path missing: ${path}`), { code: "ENOENT" });
}

fs.statSync = function (path, ...args) {
  if (path === "/.dockerenv") return input.dockerenv ? {} : missing(path);
  if (path === "/run/.containerenv") return input.containerenv ? {} : missing(path);
  return stat.call(this, path, ...args);
};
fs.readFileSync = function (path, ...args) {
  if (path === "/proc/self/cgroup") return input.cgroup ?? missing(path);
  if (path === "/proc/version") return input.version ?? missing(path);
  return read.call(this, path, ...args);
};
Object.defineProperty(process, "platform", { value: input.platform ?? "linux" });
os.release = () => input.release ?? "";

const { createTelemetry } = await import("@better-auth/telemetry");
let detected;
await createTelemetry(
  { telemetry: { enabled: true } },
  {
    skipTestCheck: true,
    async customTrack(event) {
      if (event.type === "init") {
        const { isWSL, isDocker } = event.payload.systemInfo;
        detected = { isWSL, isDocker };
      }
    },
  },
);
if (detected === undefined) throw new Error("Missing telemetry system information");
console.log(JSON.stringify(detected));
