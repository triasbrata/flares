import type { AdminContext } from "../container";

/**
 * /admin/v1/config — runtime-config override management.
 *
 * Function-based handlers: stateless, one function per endpoint, services
 * resolved from `c.var.svc` per call.
 */

/** GET /config — lists overrides. Secret values are redacted. */
export const listConfig = async (c: AdminContext) => {
  return c.json(await c.var.svc.config.list());
};

/** PUT /config — sets one override: { key, value }. */
export const setConfig = async (c: AdminContext) => {
  const body = await c.req
    .json<{ key?: string; value?: unknown }>()
    .catch(() => ({}) as Record<string, never>);
  const key = await c.var.svc.config.set(body.key, body.value);
  return c.json({ key, ok: true });
};

/** DELETE /config/:key — removes an override, reverting to env. */
export const removeConfig = async (c: AdminContext) => {
  const key = c.req.param("key") ?? "";
  await c.var.svc.config.remove(key);
  return c.json({ key, ok: true });
};
