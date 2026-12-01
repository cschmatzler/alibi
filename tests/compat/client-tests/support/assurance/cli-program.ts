import { pathToFileURL } from "node:url";

const [program, ...arguments_] = process.argv.slice(2);
const runtime = globalThis as typeof globalThis & {
  __compatRunProgram?: (work: () => Promise<unknown>) => Promise<unknown>;
};
if (!program || !runtime.__compatRunProgram) {
  throw new Error("CLI coverage runner needs a program path and coverage preload");
}

process.argv = [process.execPath, program, ...arguments_];
await runtime.__compatRunProgram(() => import(pathToFileURL(program).href));
