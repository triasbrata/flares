/**
 * Admin configuration surface: /admin/v1/config.
 *
 * Lets an operator read and change the runtime `config` overrides (see
 * src/lib/config.ts) without a redeploy. Deliberately NOT under /rest/v1 — the
 * `config` table stays hidden from the PostgREST surface, and this endpoint is
 * the only door to it. Every route requires the service-role key; the anon key
 * is never sufficient.
 */

import { Hono } from "hono";

import { createDb } from "../auth";
import type { Env } from "../env";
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
