import type { AdminContext } from "../container";
import { errors } from "../../gotrue/errors";
import type { PolicyBody } from "../services/policy.service";

/**
 * /admin/v1/policies — RLS policy management.
 *
 * Function-based handlers: stateless, one function per endpoint, services
 * resolved from `c.var.svc` per call.
 */

function idParam(c: AdminContext): number {
  const id = Number(c.req.param("id"));
  if (!Number.isInteger(id)) {
    throw errors.badRequest("invalid_policy", "id must be an integer");
  }
  return id;
}

function policyBody(c: AdminContext): Promise<PolicyBody> {
  return c.req.json<PolicyBody>().catch(() => ({}) as PolicyBody);
}

/** GET /policies[?table=] — lists RLS policies. */
export const listPolicies = async (c: AdminContext) => {
  return c.json({ policies: await c.var.svc.policies.list(c.req.query("table")) });
};

/** POST /policies — creates a policy, returns it (201). */
export const createPolicy = async (c: AdminContext) => {
  return c.json(await c.var.svc.policies.create(await policyBody(c)), 201);
};

/** PATCH /policies/:id — partial update, returns the new row. */
export const updatePolicy = async (c: AdminContext) => {
  const id = idParam(c);
  return c.json(await c.var.svc.policies.update(id, await policyBody(c)));
};

/** DELETE /policies/:id — removes a policy. */
export const removePolicy = async (c: AdminContext) => {
  const id = idParam(c);
  await c.var.svc.policies.remove(id);
  return c.json({ id, ok: true });
};
