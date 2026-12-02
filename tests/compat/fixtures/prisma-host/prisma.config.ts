import { defineConfig } from "prisma/config";

export default defineConfig({
  schema: ".tmp/schema.prisma",
  datasource: { url: "file:./.tmp/unused.sqlite" },
});
