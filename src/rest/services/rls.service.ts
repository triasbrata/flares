import type { TableInfo } from "../introspect";
import { restErrors } from "../errors";
import type { IPolicyRepository } from "../repositories/policy.repository";
import type { ITableRepository } from "../repositories/table.repository";
import {
  checkFragment,
  compileExpr,
  type Policy,
  type PolicyOperation,
  type RestAuthContext,
  type SqlFragment,
} from "../rls";

export interface IRlsService {
  usingFragment(
    table: string,
    operation: PolicyOperation,
    auth: RestAuthContext,
  ): Promise<SqlFragment | null>;
  enforceInsertChecks(
    table: TableInfo,
    auth: RestAuthContext,
    rows: Record<string, unknown>[],
  ): Promise<void>;
  enforceUpdateChecks(
    table: TableInfo,
    auth: RestAuthContext,
    sets: Record<string, unknown>,
    where: SqlFragment,
  ): Promise<void>;
}

/**
 * Policy loading and enforcement — the DB-touching half of emulated RLS.
 * Expression compilation (the pure half) stays in `../rls.ts`.
 */
export class RlsService implements IRlsService {
  constructor(
    private readonly policies: IPolicyRepository,
    private readonly tables: ITableRepository,
  ) {}

  /** Policies applying to this table+operation+role. `all` rows match every op. */
  private async policiesFor(
    table: string,
    operation: PolicyOperation,
    role: string,
  ): Promise<Policy[]> {
    const rows = await this.policies.listForTable(table);
    return rows
      .filter((r) => r.operation === operation || r.operation === "all")
      .filter((r) => {
        const roles = r.roles.split(",").map((s) => s.trim());
        return roles.includes(role) || roles.includes("*") || roles.includes("public");
      })
      .map((r) => ({ usingExpr: r.usingExpr, checkExpr: r.checkExpr }));
  }

  /**
   * USING fragment for select/update/delete. Returns:
   *   null                  → service_role (no restriction)
   *   { sql: "0=1" }        → deny (no applicable policy)
   *   { sql, params }       → OR of every applicable policy's USING
   */
  async usingFragment(
    table: string,
    operation: PolicyOperation,
    auth: RestAuthContext,
  ): Promise<SqlFragment | null> {
    if (auth.role === "service_role") return null;
    const policies = await this.policiesFor(table, operation, auth.role);
    const usable = policies.filter((p) => p.usingExpr);
    if (!usable.length) return { sql: "0=1", params: [] };

    const compiled = usable.map((p) => compileExpr(p.usingExpr!, auth));
    return {
      sql: compiled.map((f) => `(${f.sql})`).join(" OR "),
      params: compiled.flatMap((f) => f.params),
    };
  }

  /**
   * WITH CHECK, evaluated per candidate row before anything is written. The
   * overlay substitutes every column of the table, so absent keys check as
   * the NULL the insert will write.
   */
  async enforceInsertChecks(
    table: TableInfo,
    auth: RestAuthContext,
    rows: Record<string, unknown>[],
  ): Promise<void> {
    if (auth.role === "service_role") return;

    const policies = await this.policiesFor(table.name, "insert", auth.role);
    for (const row of rows) {
      const overlay = new Map(table.columns.map((col) => [col.name, row[col.name] ?? null]));
      const check = checkFragment(table.name, policies, auth, overlay);
      if (check) {
        const ok = await this.tables.first<{ ok: number | null }>(
          `SELECT (${check.sql}) AS ok`,
          check.params,
        );
        if (!ok?.ok) throw restErrors.rlsViolation(table.name);
      }
    }
  }

  /**
   * WITH CHECK against the post-update rows: assigned columns are overlaid
   * with their new values, untouched columns evaluate against the stored row.
   * A single violating row rejects the whole statement, like Postgres.
   */
  async enforceUpdateChecks(
    table: TableInfo,
    auth: RestAuthContext,
    sets: Record<string, unknown>,
    where: SqlFragment,
  ): Promise<void> {
    if (auth.role === "service_role") return;

    const policies = await this.policiesFor(table.name, "update", auth.role);
    const usable = policies.some((p) => p.checkExpr ?? p.usingExpr);
    if (!usable) return;

    const overlay = new Map(Object.entries(sets));
    const check = checkFragment(table.name, policies, auth, overlay);
    if (check) {
      const violating = await this.tables.first<{ n: number }>(
        `SELECT COUNT(*) AS n FROM "${table.name}"${where.sql}${where.sql ? " AND" : " WHERE"} NOT (${check.sql})`,
        [...where.params, ...check.params],
      );
      if (violating?.n) throw restErrors.rlsViolation(table.name);
    }
  }
}
