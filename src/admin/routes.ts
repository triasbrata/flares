/**
 * Admin surface: /admin/v1/config, /admin/v1/policies, /admin/v1/tables.
 *
 * Lets an operator read and change the runtime `config` overrides (see
 * src/lib/config.ts), manage the `rest_policy` RLS policies without a
 * redeploy, and introspect the userland schema (list tables + describe one
 * table's columns/keys) for a Supabase-style Table Editor. Deliberately NOT
 * under /rest/v1 — the config/policy tables and sqlite_master stay hidden
 * from the PostgREST surface, and these endpoints are the only door to them.
 * Every route requires the service-role key; the anon key is never
 * sufficient.
 *
 * Route registration only — request parsing in `handlers/`, business logic
 * in `services/`, drizzle access in `repositories/` (handler → service →
 * repository, see CLAUDE.md "Architecture rules").
 */

import { Hono } from "hono";

import { createDb } from "../auth";
import { bearerFrom } from "../lib/jwt";
import { resolveConfig } from "../lib/config";
import { buildAdminContainer, type AdminHonoEnv } from "./container";
import { listConfig, removeConfig, setConfig } from "./handlers/config.handler";
import {
  createPolicy,
  listPolicies,
  removePolicy,
  updatePolicy,
} from "./handlers/policy.handler";
import { describeTable, listTables } from "./handlers/schema.handler";

export const admin = new Hono<AdminHonoEnv>();

admin.use("*", async (c, next) => {
  const db = createDb(c.env);
  const cfg = await resolveConfig(c.env, db);
  const svc = buildAdminContainer(db, c.env, cfg);
  c.set("svc", svc);

  const presented =
    c.req.header("apikey") || bearerFrom(c.req.header("authorization")) || undefined;
  svc.auth.requireServiceRole(presented);

  await next();
});

admin.get("/config", listConfig);
admin.put("/config", setConfig);
admin.delete("/config/:key", removeConfig);

admin.get("/policies", listPolicies);
admin.post("/policies", createPolicy);
admin.patch("/policies/:id", updatePolicy);
admin.delete("/policies/:id", removePolicy);

admin.get("/tables", listTables);
admin.get("/tables/:table", describeTable);
