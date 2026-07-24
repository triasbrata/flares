import { errors } from "../../gotrue/errors";
import { isExposable, type TableInfo } from "../../rest/introspect";
import type { ISchemaRepository } from "../repositories/schema.repository";

/** One entry of the table listing. */
export interface TableSummary {
  name: string;
}

/** A column in a table description. */
export interface ColumnDescription {
  name: string;
  type: string;
  pk: boolean;
  notnull: boolean;
  default: string | null;
}

/** A foreign key in a table description. */
export interface ForeignKeyDescription {
  column: string;
  references: { table: string; column: string };
}

/** Full introspection of one table. */
export interface TableDescription {
  name: string;
  columns: ColumnDescription[];
  primaryKey: string[];
  foreignKeys: ForeignKeyDescription[];
}

export interface ISchemaService {
  listTables(): Promise<TableSummary[]>;
  describeTable(name: string): Promise<TableDescription>;
}

/**
 * Schema introspection for the admin surface: which userland tables exist and
 * what their columns/keys are. Mirrors what Supabase's Table Editor needs so
 * the dashboard can render typed column headers without the developer typing
 * table names. Internal tables (drizzle-owned, sqlite_*, _cf_*, d1_migrations)
 * are hidden via `isExposable`.
 */
export class SchemaService implements ISchemaService {
  constructor(private readonly schema: ISchemaRepository) {}

  async listTables(): Promise<TableSummary[]> {
    const names = await this.schema.listTableNames();
    return names
      .filter(isExposable)
      .sort((a, b) => a.localeCompare(b))
      .map((name) => ({ name }));
  }

  async describeTable(name: string): Promise<TableDescription> {
    const info = await this.schema.tableInfo(name);
    if (!info) {
      throw errors.notFound("table_not_found", `No exposable table named ${name}`);
    }
    return this.toDescription(info);
  }

  private toDescription(info: TableInfo): TableDescription {
    return {
      name: info.name,
      columns: info.columns.map((c) => ({
        name: c.name,
        type: c.type,
        pk: c.pk,
        notnull: c.notnull,
        default: c.default,
      })),
      primaryKey: info.pk,
      foreignKeys: info.fks.map((f) => ({
        column: f.from,
        references: { table: f.table, column: f.to },
      })),
    };
  }
}
