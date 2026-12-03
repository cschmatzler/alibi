import { createHash } from "node:crypto";
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { Session } from "node:inspector";
import { fileURLToPath } from "node:url";

const { entry, kind, receipt, output, decoyOutput } = JSON.parse(
  process.env.ALIBI_CLI_CONFIG_OBSERVATION,
);
const hash = createHash("sha256")
  .update(readFileSync(fileURLToPath(entry)))
  .digest("hex");
if (hash !== "8fb692b01c3f189988f8b8ebb195b1704d7176367dfad83749f5fea9288f8bd2") {
  throw new Error("Unrecognized pinned auth CLI bundle");
}

const placeholder = kind === "placeholder";
const functionName = placeholder ? "generateAction" : "getBetterAuthInfo";
const properties = {
  adapter: 'databaseIsFunction: typeof config.database === "function"',
  github: `socialProviders: { github: {
    clientId: config.socialProviders?.github?.clientId === "test-id" ? "test-id" : undefined,
    clientSecret: config.socialProviders?.github?.clientSecret === "test-secret" ? "test-secret" : undefined
  } }`,
  placeholder: "appName: config.appName",
};
if (!Object.hasOwn(properties, kind)) throw new Error("Unknown CLI config observation");

const session = new Session();
session.connect();

function post(method, args = {}) {
  let response;
  session.post(method, args, (error, value) => {
    response = { error, value };
  });
  if (!response) throw new Error(`Asynchronous inspector response for ${method}`);
  if (response.error) throw response.error;
  return response.value;
}

let breakpointId;
session.on("Debugger.scriptParsed", ({ params: { url, scriptId } }) => {
  if (url !== entry) return;
  const { scriptSource } = post("Debugger.getScriptSource", { scriptId });
  // Coverage can embed an escaped copy of the original source before the executable code.
  const start = scriptSource.lastIndexOf(`async function ${functionName}(`);
  // The first cleanup call is inside the failed-load branch.
  const anchor = placeholder
    ? /await removeGeneratedStub\(\)/g
    : /sanitizeBetterAuthConfig\(config\)/g;
  const match = [...scriptSource.slice(start).matchAll(anchor)][placeholder ? 1 : 0];
  if (start < 0 || !match) throw new Error("Missing CLI config observation point");
  const lines = scriptSource.slice(0, start + match.index).split("\n");
  const location = { scriptId, lineNumber: lines.length - 1, columnNumber: lines.at(-1).length };
  const breakpoint = post("Debugger.setBreakpoint", { location });
  if (
    breakpoint.actualLocation.scriptId !== location.scriptId ||
    breakpoint.actualLocation.lineNumber !== location.lineNumber ||
    breakpoint.actualLocation.columnNumber !== location.columnNumber
  ) {
    throw new Error("CLI config breakpoint moved");
  }
  breakpointId = breakpoint.breakpointId;
});

session.on("Debugger.paused", ({ params: { hitBreakpoints, callFrames } }) => {
  if (!hitBreakpoints?.includes(breakpointId)) return;
  try {
    const [frame] = callFrames;
    if (frame.functionName !== functionName) throw new Error("Unexpected CLI config call frame");
    // The only credential values permitted in the receipt are the pinned synthetic literals.
    const { result, exceptionDetails } = post("Debugger.evaluateOnCallFrame", {
      callFrameId: frame.callFrameId,
      expression: `config === null ? null : ({
        emailAndPassword: { enabled: config.emailAndPassword?.enabled === true },
        ${properties[kind]}
      })`,
      returnByValue: true,
    });
    if (exceptionDetails || result.value === undefined) {
      throw new Error("Could not observe the CLI config return value");
    }
    const files = placeholder && {
      exists: existsSync(output),
      empty: existsSync(output) && readFileSync(output).byteLength === 0,
      ...(decoyOutput && { decoyExists: existsSync(decoyOutput) }),
    };
    writeFileSync(receipt, JSON.stringify({ config: result.value, ...(files && { files }) }), {
      flag: "wx",
      mode: 0o600,
    });
  } finally {
    post("Debugger.resume");
    session.disconnect();
  }
});

post("Debugger.enable");
