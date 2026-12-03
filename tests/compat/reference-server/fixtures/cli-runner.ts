import { execFile } from "node:child_process";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";

const execute = promisify(execFile);
const cli = fileURLToPath(new URL("../node_modules/auth/dist/index.mjs", import.meta.url));

type CliOptions = {
  cwd: string;
  env: NodeJS.ProcessEnv;
  timeout: number;
  vitestReceiptDirectory?: string;
};
type CliResult = { code: number; stdout: string; stderr: string };
type CliRunner = (args: string[], options: CliOptions) => Promise<CliResult>;

export async function collectCliExit(
  pending: Promise<{ stdout: string; stderr: string }>,
): Promise<CliResult> {
  try {
    return { code: 0, ...(await pending) };
  } catch (error) {
    if (
      error instanceof Error &&
      "code" in error &&
      typeof error.code === "number" &&
      "stdout" in error &&
      typeof error.stdout === "string" &&
      "stderr" in error &&
      typeof error.stderr === "string"
    ) {
      return { code: error.code, stdout: error.stdout, stderr: error.stderr };
    }
    throw error;
  }
}

let executeCli: CliRunner = (args, options) =>
  collectCliExit(execute(process.execPath, args, options));

export function setCliRunner(runner: CliRunner) {
  executeCli = runner;
}

type ProjectEnvironment = Partial<
  Pick<
    NodeJS.ProcessEnv,
    "PATH" | "CI" | "NODE_ENV" | "npm_config_user_agent" | "BETTER_AUTH_TELEMETRY_DISABLED"
  >
>;

export function runPinnedCli(cwd: string, args: string[], environment?: ProjectEnvironment) {
  return runProgram(cli, cwd, args, environment);
}

export function runProgram(
  program: string,
  cwd: string,
  args: string[],
  environment?: ProjectEnvironment,
) {
  return executeCli([program, ...args], {
    cwd,
    env: { PATH: process.env.PATH, NO_COLOR: "1", BETTER_AUTH_TELEMETRY: "false", ...environment },
    timeout: 10_000,
  });
}

export function runVitestProbe(
  cwd: string,
  receiptDirectory: string,
  file: string,
  receipt: string,
) {
  const vitest = fileURLToPath(new URL("../node_modules/vitest/vitest.mjs", import.meta.url));
  return executeCli([vitest, "run", "--pool=forks", "--no-file-parallelism", file], {
    cwd,
    env: {
      PATH: process.env.PATH,
      NO_COLOR: "1",
      ALIBI_ADAPTER_FIXTURE_RECEIPT: receipt,
      COMPAT_ASSURANCE_ADAPTER_CALLBACKS: process.env.COMPAT_ASSURANCE_ADAPTER_CALLBACKS,
    },
    timeout: 25_000,
    vitestReceiptDirectory: receiptDirectory,
  });
}
