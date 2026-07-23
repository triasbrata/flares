/**
 * Admin surface: /admin/v1/config and /admin/v1/policies.
 *
 * Lets an operator read and change the runtime `config` overrides (see
 * src/lib/config.ts) and manage the `rest_policy` RLS policies without a
 * redeploy. Deliberately NOT under /rest/v1 — both tables stay hidden from
 * the PostgREST surface, and these endpoints are the only door to them.
 * Every route requires the service-role key; the anon key is never
 * sufficient.
 */

import { eq } from "drizzle-orm";
import { Hono } from "hono";

import { createDb } from "../auth";
import type { Env } from "../env";
import { restPolicy } from "../db/schema";
import { errors } from "../gotrue/errors";
import { safeEqual } from "../lib/apikey";
import {
  CONFIG_KEYS,
  deleteConfig,
  isConfigKey,
  listConfig,
  resolveConfig,
  setConfig,
} from "../lib/config";
import { isExposable } from "../rest/introspect";
import { compileExpr, type RestAuthContext } from "../rest/rls";

export const admin = new Hono<{ Bindings: Env }>();

/**
 * Requires the service-role key. Both the deployment env value and any DB
 * override are accepted, so rotating the key through the config table cannot
 * lock the operator out via a stale-or-typo'd value.
 */
admin.use("*", async (c, next) => {
  const db = createDb(c.env);
  const resolved = await resolveConfig(c.env, db);

  const candidates = [c.env.SERVICE_ROLE_KEY, resolved.SERVICE_ROLE_KEY].filter(
    (k): k is string => Boolean(k),
  );
  if (candidates.length === 0) {
    throw errors.internal("Server is missing SERVICE_ROLE_KEY");
  }

  const authorization = c.req.header("authorization") ?? "";
  const bearer = authorization.toLowerCase().startsWith("bearer ")
    ? authorization.slice(7)
    : "";
  const presented = c.req.header("apikey") || bearer;
  if (!presented) {
    throw errors.unauthorized("no_api_key", "No API key found in request");
  }

  const ok = candidates.some((key) => safeEqual(presented, key));
  if (!ok) {
    throw errors.forbidden("not_admin", "Service role key required");
  }

  await next();
});

/** GET /admin/v1/config — lists overrides. Secret values are redacted. */
admin.get("/config", async (c) => {
  const items = await listConfig(createDb(c.env));
  return c.json({ keys: CONFIG_KEYS, config: items });
});

/** PUT /admin/v1/config — sets one override: { key, value }. */
admin.put("/config", async (c) => {
  const body = await c.req
    .json<{ key?: string; value?: unknown }>()
    .catch(() => ({}) as Record<string, never>);

  if (!body.key || !isConfigKey(body.key)) {
    throw errors.badRequest("invalid_config_key", `Unknown or non-overridable key: ${body.key ?? ""}`);
  }
  if (typeof body.value !== "string") {
    throw errors.badRequest("invalid_config_value", "value must be a string");
  }

  await setConfig(c.env, createDb(c.env), body.key, body.value);
  return c.json({ key: body.key, ok: true });
});

/** DELETE /admin/v1/config/:key — removes an override, reverting to env. */
admin.delete("/config/:key", async (c) => {
  const key = c.req.param("key");
  if (!isConfigKey(key)) {
    throw errors.badRequest("invalid_config_key", `Unknown or non-overridable key: ${key}`);
  }
  await deleteConfig(createDb(c.env), key);
  return c.json({ key, ok: true });
});

// --- RLS policies (`rest_policy`) ------------------------------------------

const POLICY_OPERATIONS = new Set(["select", "insert", "update", "delete", "all"]);

interface PolicyBody {
  name?: unknown;
  table?: unknown;
  operation?: unknown;
  roles?: unknown;
  using?: unknown;
  check?: unknown;
}

/** Row → wire shape (Postgres CREATE POLICY vocabulary: using / check). */
function policyJson(row: typeof restPolicy.$inferSelect) {
  return {
    id: row.id,
    name: row.name,
    table: row.tableName,
    operation: row.operation,
    roles: row.roles,
    using: row.usingExpr,
    check: row.checkExpr,
  };
}

/**
 * Validates a policy expression the same way the REST layer will evaluate it:
 * it must compile (rejects auth.jwt(), unbalanced auth.* syntax) and must be a
 * single expression — a `;` can smuggle a second statement into the built SQL.
 */
function validateExpr(field: "using" | "check", expr: string): void {
  if (expr.includes(";")) {
    throw errors.badRequest("invalid_policy", `${field} must be a single SQL expression (no ';')`);
  }
  const dummy: RestAuthContext = { role: "authenticated", uid: "x", email: "x", claims: null };
  try {
    compileExpr(expr, dummy);
  } catch (e) {
    const message = e instanceof Error ? e.message : String(e);
    throw errors.badRequest("invalid_policy", `${field}: ${message}`);
  }
}

/**
 * Validates + normalizes a policy body. `partial` allows absent fields
 * (PATCH); a full body (POST) must carry table, operation, and at least one
 * of using/check.
 */
function parsePolicyBody(body: PolicyBody, partial: boolean) {
  const out: Partial<typeof restPolicy.$inferInsert> = {};

  if (body.table !== undefined || !partial) {
    if (typeof body.table !== "string" || !isExposable(body.table)) {
      throw errors.badRequest("invalid_policy", `table must name an exposable table, got: ${String(body.table ?? "")}`);
    }
    out.tableName = body.table;
  }
  if (body.operation !== undefined || !partial) {
    if (typeof body.operation !== "string" || !POLICY_OPERATIONS.has(body.operation)) {
      throw errors.badRequest("invalid_policy", "operation must be one of select|insert|update|delete|all");
    }
    out.operation = body.operation;
  }
  if (body.roles !== undefined) {
    if (typeof body.roles !== "string" || !body.roles.trim()) {
      throw errors.badRequest("invalid_policy", "roles must be a non-empty comma-separated string");
    }
    out.roles = body.roles;
  }
  if (body.name !== undefined) {
    if (body.name !== null && typeof body.name !== "string") {
      throw errors.badRequest("invalid_policy", "name must be a string or null");
    }
    out.name = body.name;
  }
  for (const field of ["using", "check"] as const) {
    const value = body[field];
    if (value === undefined) continue;
    if (value !== null && typeof value !== "string") {
      throw errors.badRequest("invalid_policy", `${field} must be a string or null`);
    }
    if (typeof value === "string") validateExpr(field, value);
    if (field === "using") out.usingExpr = value;
    else out.checkExpr = value;
  }
  if (!partial && out.usingExpr == null && out.checkExpr == null) {
    throw errors.badRequest("invalid_policy", "at least one of using/check is required");
  }

  return out;
}

/** GET /admin/v1/policies[?table=] — lists RLS policies. */
admin.get("/policies", async (c) => {
  const db = createDb(c.env);
  const table = c.req.query("table");
  const rows = table
    ? await db.select().from(restPolicy).where(eq(restPolicy.tableName, table))
    : await db.select().from(restPolicy);
  return c.json({ policies: rows.map(policyJson) });
});

/** POST /admin/v1/policies — creates a policy, returns it (201). */
admin.post("/policies", async (c) => {
  const body = await c.req.json<PolicyBody>().catch(() => ({}) as PolicyBody);
  const values = parsePolicyBody(body, false) as typeof restPolicy.$inferInsert;
  const [row] = await createDb(c.env).insert(restPolicy).values(values).returning();
  if (!row) throw errors.internal("Policy insert returned no row");
  return c.json(policyJson(row), 201);
});

/** PATCH /admin/v1/policies/:id — partial update, returns the new row. */
admin.patch("/policies/:id", async (c) => {
  const id = Number(c.req.param("id"));
  if (!Number.isInteger(id)) {
    throw errors.badRequest("invalid_policy", "id must be an integer");
  }
  const body = await c.req.json<PolicyBody>().catch(() => ({}) as PolicyBody);
  const values = parsePolicyBody(body, true);
  if (Object.keys(values).length === 0) {
    throw errors.badRequest("invalid_policy", "no fields to update");
  }
  const [row] = await createDb(c.env)
    .update(restPolicy)
    .set(values)
    .where(eq(restPolicy.id, id))
    .returning();
  if (!row) throw errors.notFound("policy_not_found", `No policy with id ${id}`);
  return c.json(policyJson(row));
});

/** DELETE /admin/v1/policies/:id — removes a policy. */
admin.delete("/policies/:id", async (c) => {
  const id = Number(c.req.param("id"));
  if (!Number.isInteger(id)) {
    throw errors.badRequest("invalid_policy", "id must be an integer");
  }
  const [row] = await createDb(c.env)
    .delete(restPolicy)
    .where(eq(restPolicy.id, id))
    .returning();
  if (!row) throw errors.notFound("policy_not_found", `No policy with id ${id}`);
  return c.json({ id, ok: true });
});
