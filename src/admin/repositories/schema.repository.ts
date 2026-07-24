import type { TableInfo } from "../../rest/introspect";
import { TableRepository } from "../../rest/repositories/table.repository";

export interface ISchemaRepository {
  /** Every table name in the database (type='table'), unfiltered. */
  listTableNames(): Promise<string[]>;
  /** PRAGMA introspection of one exposable table; null when hidden/missing. */
  tableInfo(name: string): Promise<TableInfo | null>;
}

/**
 * Raw D1 access for schema introspection on the admin surface. Owns the
 * `sqlite_master` read (deliberately kept off the PostgREST surface) and
 * reuses the REST layer's `TableRepository` for the per-table PRAGMA
 * introspection rather than duplicating that logic.
 */
export class SchemaRepository implements ISchemaRepository {
  private readonly tables: TableRepository;

  constructor(private readonly db: D1Database) {
    this.tables = new TableRepository(db);
  }

  async listTableNames(): Promise<string[]> {
    const rows = await this.db
      .prepare("SELECT name FROM sqlite_master WHERE type = 'table'")
      .all<{ name: string }>();
    return rows.results.map((r) => r.name);
  }

  tableInfo(name: string): Promise<TableInfo | null> {
    return this.tables.tableInfo(name);
  }
}
