
import "dotenv/config";
import { defineConfig, env } from "prisma/config";

// Prisma configuration
export default defineConfig({

  // Location of Prisma schema file
  schema: "prisma/schema.prisma",

  // Location where migration files will be stored
  migrations: {
    path: "prisma/migrations",
  },

  // PostgreSQL database connection
  datasource: {
    url: env("DATABASE_URL"),
  },

});
