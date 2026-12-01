import { afterAll } from "vitest";

if (globalThis.__compatBeginVitest) {
  globalThis.__compatBeginVitest();
  afterAll(() => globalThis.__compatFinishVitest());
}
