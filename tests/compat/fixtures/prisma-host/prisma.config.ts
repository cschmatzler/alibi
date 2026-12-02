import { defineConfig } from "prisma/config";

const provider = process.env.PRISMA_PROBE_PROVIDER ?? "sqlite";

const testUrls: Record<string, string> = {
  sqlite: "file:./.tmp/unused.sqlite",
  postgresql: "postgresql://unused@127.0.0.1/unused",
  mysql: "mysql://unused@127.0.0.1/unused",
};

export default defineConfig({
  schema: `.tmp/${provider}/schema.prisma`,
  datasource: { url: testUrls[provider] },
});
