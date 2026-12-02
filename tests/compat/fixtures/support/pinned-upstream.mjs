import { readFile } from "node:fs/promises";

export const pin = Object.freeze(
  JSON.parse(await readFile(new URL("../../upstream-source.json", import.meta.url), "utf8")),
);
