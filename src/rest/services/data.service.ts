import type { Env } from "../../env";
import { restErrors } from "../errors";
import type { TableInfo } from "../introspect";
import type { ParsedQuery, SelectEmbed } from "../parser";
import type { ITableRepository } from "../repositories/table.repository";
import type { RestAuthContext } from "../rls";
import type { IRlsService } from "./rls.service";
import {
  buildDelete,
  buildInsert,
  buildUpdate,
  embedToSql,
  filtersToSql,
  orderClause,
  selectList,
  whereClause,
  type ResolvedEmbed,
} from "../sql";

/** PostgREST's max-rows: the hard cap on rows a single GET may return. */
const DEFAULT_MAX_ROWS = 1000;

export interface SelectResult {
  rows: Record<string, unknown>[];
  /** Exact total when `Prefer: count=exact` was requested, else null. */
  total: number | null;
  offset: number;
}

export interface IRestDataService {
  requireTable(name: string): Promise<TableInfo>;
  select(
    table: TableInfo,
    query: ParsedQuery,
    auth: RestAuthContext,
    opts: { countExact: boolean },
  ): Promise<SelectResult>;
  insert(
    table: TableInfo,
    query: ParsedQuery,
    auth: RestAuthContext,
    rows: Record<string, unknown>[],
    opts: { returning: boolean; resolution?: "merge-duplicates" | "ignore-duplicates" },
  ): Promise<Record<string, unknown>[]>;
  update(
    table: TableInfo,
    query: ParsedQuery,
    auth: RestAuthContext,
    sets: Record<string, unknown>,
    opts: { returning: boolean },
  ): Promise<Record<string, unknown>[]>;
  remove(
    table: TableInfo,
    query: ParsedQuery,
    auth: RestAuthContext,
    opts: { returning: boolean },
  ): Promise<Record<string, unknown>[]>;
}

/**
 * PostgREST-shaped data operations: RLS-aware SQL assembly (builders from
 * `sql.ts`, policy fragments from RlsService) and execution through the
 * table repository.
 */
export class RestDataService implements IRestDataService {
  constructor(
    private readonly cfg: Env,
    private readonly tables: ITableRepository,
    private readonly rls: IRlsService,
  ) {}

  async requireTable(name: string): Promise<TableInfo> {
    const info = await this.tables.tableInfo(name);
    if (!info) throw restErrors.unknownTable(name);
    return info;
  }

  /**
   * Resolves each embed in the select list: introspects the embedded table and
   * compiles its correlated subquery with the embedded table's own select RLS.
   * Hidden/unknown tables surface as PGRST200, same as a missing FK.
   */
  private async resolveEmbeds(
    parent: TableInfo,
    query: ParsedQuery,
    auth: RestAuthContext,
  ): Promise<Map<SelectEmbed, ReturnType<typeof embedToSql>>> {
    const parts = new Map<SelectEmbed, ReturnType<typeof embedToSql>>();
    for (const item of query.select) {
      if (item.kind !== "embed") continue;
      const embedTable = await this.tables.tableInfo(item.table);
      if (!embedTable) throw restErrors.unknownRelationship(parent.name, item.table);
      const rls = await this.rls.usingFragment(embedTable.name, "select", auth);
      parts.set(item, embedToSql(parent, item, embedTable, rls));
    }
    return parts;
  }

  /** Embedded values come back as JSON text; decode them in place. */
  private decodeEmbeds(rows: Record<string, unknown>[], embeds: ResolvedEmbed[]): void {
    for (const row of rows) {
      for (const embed of embeds) {
        const raw = row[embed.alias];
        if (embed.toOne) {
          row[embed.alias] = typeof raw === "string" ? JSON.parse(raw) : null;
        } else {
          row[embed.alias] = typeof raw === "string" ? JSON.parse(raw) : [];
        }
      }
    }
  }

  async select(
    table: TableInfo,
    query: ParsedQuery,
    auth: RestAuthContext,
    opts: { countExact: boolean },
  ): Promise<SelectResult> {
    const rls = await this.rls.usingFragment(table.name, "select", auth);
    const embedParts = await this.resolveEmbeds(table, query, auth);
    const list = selectList(table, query.select, embedParts);
    const filters = filtersToSql(table, query.filters);
    const where = whereClause(filters.sql ? filters : null, rls);

    const maxRows = Number(this.cfg.REST_MAX_ROWS ?? DEFAULT_MAX_ROWS);
    const limit = Math.min(query.limit ?? maxRows, maxRows);
    const offset = query.offset ?? 0;

    const sql = `SELECT ${list.sql} FROM "${table.name}"${where.sql}${orderClause(table, query.order)} LIMIT ? OFFSET ?`;
    const rows = await this.tables.all(sql, [...list.params, ...where.params, limit, offset]);
    this.decodeEmbeds(rows, list.embeds);

    let total: number | null = null;
    if (opts.countExact) {
      const countSql = `SELECT COUNT(*) AS n FROM "${table.name}"${where.sql}`;
      const count = await this.tables.first<{ n: number }>(countSql, where.params);
      total = count?.n ?? 0;
    }

    return { rows, total, offset };
  }

  async insert(
    table: TableInfo,
    query: ParsedQuery,
    auth: RestAuthContext,
    rows: Record<string, unknown>[],
    opts: { returning: boolean; resolution?: "merge-duplicates" | "ignore-duplicates" },
  ): Promise<Record<string, unknown>[]> {
    await this.rls.enforceInsertChecks(table, auth, rows);

    const plan = buildInsert(table, rows, {
      returning: opts.returning,
      onConflict: query.onConflict,
      resolution: opts.resolution,
    });
    return this.tables.all(plan.sql, plan.params);
  }

  async update(
    table: TableInfo,
    query: ParsedQuery,
    auth: RestAuthContext,
    sets: Record<string, unknown>,
    opts: { returning: boolean },
  ): Promise<Record<string, unknown>[]> {
    const filters = filtersToSql(table, query.filters);
    const rls = await this.rls.usingFragment(table.name, "update", auth);
    const where = whereClause(filters.sql ? filters : null, rls);

    await this.rls.enforceUpdateChecks(table, auth, sets, where);

    const plan = buildUpdate(table, sets, where, opts.returning);
    return this.tables.all(plan.sql, plan.params);
  }

  async remove(
    table: TableInfo,
    query: ParsedQuery,
    auth: RestAuthContext,
    opts: { returning: boolean },
  ): Promise<Record<string, unknown>[]> {
    const filters = filtersToSql(table, query.filters);
    const rls = await this.rls.usingFragment(table.name, "delete", auth);
    const where = whereClause(filters.sql ? filters : null, rls);

    const plan = buildDelete(table, where, opts.returning);
    return this.tables.all(plan.sql, plan.params);
  }
}
