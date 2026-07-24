import type { AdminContext } from "../container";

/**
 * /admin/v1/tables — schema introspection.
 *
 * Function-based handlers: stateless, one function per endpoint, services
 * resolved from `c.var.svc` per call.
 */

/** GET /tables — lists exposable userland tables, sorted by name. */
export const listTables = async (c: AdminContext) => {
  return c.json({ tables: await c.var.svc.schema.listTables() });
};

/** GET /tables/:table — full introspection of one table (404 if hidden/missing). */
export const describeTable = async (c: AdminContext) => {
  return c.json(await c.var.svc.schema.describeTable(c.req.param("table") ?? ""));
};
