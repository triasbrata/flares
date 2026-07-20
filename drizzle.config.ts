import { defineConfig } from "drizzle-kit";

/**
 * Only used to *generate* SQL into migrations/. Applying happens through
 * `wrangler d1 migrations apply`, since D1 is not reachable outside a Worker.
 */
export default defineConfig({
  dialect: "sqlite",
  schema: "./src/db/schema.ts",
  out: "./migrations",
});
