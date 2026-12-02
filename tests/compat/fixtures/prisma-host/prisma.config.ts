import { defineConfig } from "prisma/config";

const provider = process.env.PRISMA_PROBE_PROVIDER ?? "sqlite";

export default defineConfig({
  schema: `.tmp/${provider}/schema.prisma`,
  datasource: {
    url:
      provider === "sqlite" ? "file:./.tmp/unused.sqlite" : "postgresql://unused@127.0.0.1/unused",
  },
});
