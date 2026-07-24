import { isExposable, type ColumnInfo, type TableInfo } from "../introspect";

export interface ITableRepository {
  tableInfo(name: string): Promise<TableInfo | null>;
  all<T = Record<string, unknown>>(sql: string, params: unknown[]): Promise<T[]>;
  first<T = Record<string, unknown>>(sql: string, params: unknown[]): Promise<T | null>;
}

/**
 * All raw D1 access for the REST surface: PRAGMA introspection of userland
 * tables and execution of the SQL the builders in `sql.ts` produce. The REST
 * surface deliberately bypasses drizzle — userland tables are not in the
 * schema; they are discovered at runtime.
 */
export class TableRepository implements ITableRepository {
  constructor(private readonly db: D1Database) {}

  /**
   * Introspects one exposable table — the SQLite equivalent of PostgREST's
   * schema cache. Returns null when the table is internal, missing, or the
   * name is not a plain identifier — callers map null to PGRST205 so hidden
   * and nonexistent tables are indistinguishable.
   */
  async tableInfo(name: string): Promise<TableInfo | null> {
    if (!isExposable(name)) return null;

    const cols = await this.db.prepare(`PRAGMA table_info("${name}")`).all<{
      name: string;
      type: string;
      notnull: number;
      dflt_value: string | null;
      pk: number;
    }>();
    if (!cols.results.length) return null;

    const fks = await this.db.prepare(`PRAGMA foreign_key_list("${name}")`).all<{
      table: string;
      from: string;
      to: string | null;
    }>();

    const columns: ColumnInfo[] = cols.results.map((c) => ({
      name: c.name,
      type: c.type ?? "",
      pk: c.pk > 0,
      notnull: c.notnull > 0,
      default: c.dflt_value ?? null,
    }));

    return {
      name,
      columns,
      columnNames: new Set(columns.map((c) => c.name)),
      pk: cols.results
        .filter((c) => c.pk > 0)
        .sort((a, b) => a.pk - b.pk)
        .map((c) => c.name),
      fks: fks.results.map((f) => ({ from: f.from, table: f.table, to: f.to ?? "rowid" })),
    };
  }

  async all<T = Record<string, unknown>>(sql: string, params: unknown[]): Promise<T[]> {
    const result = await this.db
      .prepare(sql)
      .bind(...params)
      .all<T>();
    return result.results;
  }

  first<T = Record<string, unknown>>(sql: string, params: unknown[]): Promise<T | null> {
    return this.db
      .prepare(sql)
      .bind(...params)
      .first<T>();
  }
}
