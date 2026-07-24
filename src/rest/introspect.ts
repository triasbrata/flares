/**
 * Table-exposure rules and introspection types for /rest/v1.
 *
 * There is no static registry of userland tables: developers create them with
 * their own D1 migrations, and `TableRepository.tableInfo` discovers them via
 * PRAGMAs — the SQLite equivalent of PostgREST's schema cache. Flares' own
 * tables (auth, policies, rate limits) are never exposed.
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
  /** Declared type as written in the schema ("TEXT", "uuid", "timestamptz", …, possibly ""). */
  type: string;
  pk: boolean;
  /** NOT NULL constraint present. */
  notnull: boolean;
  /** Default-value expression as SQLite reports it, or null when none. */
  default: string | null;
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
