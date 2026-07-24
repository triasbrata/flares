import { errors } from "../../gotrue/errors";
import { isExposable } from "../../rest/introspect";
import { compileExpr, type RestAuthContext } from "../../rest/rls";
import type {
  IPolicyAdminRepository,
  PolicyInsert,
  PolicyPatch,
  PolicyRow,
} from "../repositories/policy-admin.repository";

const POLICY_OPERATIONS = new Set(["select", "insert", "update", "delete", "all"]);

export interface PolicyBody {
  name?: unknown;
  table?: unknown;
  operation?: unknown;
  roles?: unknown;
  using?: unknown;
  check?: unknown;
}

export interface PolicyJson {
  id: number;
  name: string | null;
  table: string;
  operation: string;
  roles: string;
  using: string | null;
  check: string | null;
}

/** Row → wire shape (Postgres CREATE POLICY vocabulary: using / check). */
export function policyJson(row: PolicyRow): PolicyJson {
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

export interface IPolicyService {
  list(table?: string): Promise<PolicyJson[]>;
  create(body: PolicyBody): Promise<PolicyJson>;
  update(id: number, body: PolicyBody): Promise<PolicyJson>;
  remove(id: number): Promise<void>;
}

/** RLS-policy management: validation + CRUD on `rest_policy`. */
export class PolicyService implements IPolicyService {
  constructor(private readonly policies: IPolicyAdminRepository) {}

  /**
   * Validates a policy expression the same way the REST layer will evaluate
   * it: it must compile (rejects auth.jwt(), unbalanced auth.* syntax) and
   * must be a single expression — a `;` can smuggle a second statement into
   * the built SQL.
   */
  private validateExpr(field: "using" | "check", expr: string): void {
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
  private parseBody(body: PolicyBody, partial: boolean): PolicyPatch {
    const out: PolicyPatch = {};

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
      if (typeof value === "string") this.validateExpr(field, value);
      if (field === "using") out.usingExpr = value;
      else out.checkExpr = value;
    }
    if (!partial && out.usingExpr == null && out.checkExpr == null) {
      throw errors.badRequest("invalid_policy", "at least one of using/check is required");
    }

    return out;
  }

  async list(table?: string): Promise<PolicyJson[]> {
    const rows = await this.policies.list(table);
    return rows.map(policyJson);
  }

  async create(body: PolicyBody): Promise<PolicyJson> {
    const values = this.parseBody(body, false) as PolicyInsert;
    const row = await this.policies.insert(values);
    if (!row) throw errors.internal("Policy insert returned no row");
    return policyJson(row);
  }

  async update(id: number, body: PolicyBody): Promise<PolicyJson> {
    const values = this.parseBody(body, true);
    if (Object.keys(values).length === 0) {
      throw errors.badRequest("invalid_policy", "no fields to update");
    }
    const row = await this.policies.update(id, values);
    if (!row) throw errors.notFound("policy_not_found", `No policy with id ${id}`);
    return policyJson(row);
  }

  async remove(id: number): Promise<void> {
    const row = await this.policies.delete(id);
    if (!row) throw errors.notFound("policy_not_found", `No policy with id ${id}`);
  }
}
