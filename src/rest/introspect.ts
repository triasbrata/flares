/**
 * Runtime table introspection for /rest/v1.
 *
 * There is no static registry of userland tables: developers create them with
 * their own D1 migrations, and this module discovers them via PRAGMAs — the
 * SQLite equivalent of PostgREST's schema cache. Flares' own tables (auth,
 * policies, rate limits) are never exposed.
 */

import { getTableName } from "drizzle-orm";

import { schema } from "../db/schema";

/** Every table drizzle knows about is internal, plus D1/SQLite bookkeeping. */
const INTERNAL_TABLES = new Set<string>([
  ...Object.values(schema).map((t) => getTableName(t)),
  "d1_migrations",
]);

export interface ColumnInfo {
  name: string;
  /** Declared type, uppercased ("TEXT", "INTEGER", …, possibly ""). */
  type: string;
  pk: boolean;
}

export interface ForeignKey {
  /** Column on this table. */
  from: string;
  /** Referenced table. */
  table: string;
  /** Referenced column (defaults to the target's rowid pk when absent). */
  to: string;
}

export interface TableInfo {
  name: string;
  columns: ColumnInfo[];
  columnNames: Set<string>;
  /** Primary-key column names, in order. */
  pk: string[];
  fks: ForeignKey[];
}

/** SQL identifiers reach string-built PRAGMAs, so the charset stays strict. */
const IDENT = /^[A-Za-z_][A-Za-z0-9_]*$/;

export function isExposable(name: string): boolean {
  return (
    IDENT.test(name) &&
    !INTERNAL_TABLES.has(name) &&
    !name.startsWith("sqlite_") &&
    !name.startsWith("_cf_")
  );
}

/**
 * Introspects one exposable table. Returns null when the table is internal,
 * missing, or the name is not a plain identifier — callers map null to
 * PGRST205 so hidden and nonexistent tables are indistinguishable.
 */
export async function tableInfo(db: D1Database, name: string): Promise<TableInfo | null> {
  if (!isExposable(name)) return null;

  const cols = await db.prepare(`PRAGMA table_info("${name}")`).all<{
    name: string;
    type: string;
    pk: number;
  }>();
  if (!cols.results.length) return null;

  const fks = await db.prepare(`PRAGMA foreign_key_list("${name}")`).all<{
    table: string;
    from: string;
    to: string | null;
  }>();

  const columns: ColumnInfo[] = cols.results.map((c) => ({
    name: c.name,
    type: (c.type ?? "").toUpperCase(),
    pk: c.pk > 0,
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
