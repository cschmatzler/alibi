import { createVitestConfig } from "@lynx-js/react/testing-library/vitest-config";
import { defineConfig, mergeConfig } from "vitest/config";

export default mergeConfig(
  createVitestConfig(),
  defineConfig({ test: { server: { deps: { inline: [/better-auth/] } } } }),
);
