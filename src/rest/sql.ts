/**
 * SQL generation for /rest/v1. Everything user-controlled is either validated
 * as an identifier against the introspected catalog (column/table names) or
 * bound as a parameter (values) — no user value is ever concatenated into SQL.
 */

import { restErrors } from "./errors";
import type { TableInfo } from "./introspect";
import type {
  Cond,
  OrderTerm,
  SelectColumn,
  SelectEmbed,
  SelectItem,
  SelectStar,
} from "./parser";
import { bindable, type SqlFragment } from "./rls";

const OP_SQL: Record<string, string> = {
  eq: "=",
  neq: "<>",
  gt: ">",
  gte: ">=",
  lt: "<",
  lte: "<=",
  like: "LIKE",
  ilike: "LIKE", // SQLite LIKE is ASCII case-insensitive already
};

function quote(identifier: string): string {
  // Double any embedded quote so a value can never break out of the identifier.
  // Table/column names are already catalog-validated and aliases are checked
  // against IDENT in the parser; this is the last line against identifier
  // injection regardless.
  return `"${identifier.replaceAll('"', '""')}"`;
}

export function assertColumn(table: TableInfo, column: string): string {
  if (!table.columnNames.has(column)) {
    throw restErrors.unknownColumn(table.name, column);
  }
  return column;
}

// ---------------------------------------------------------------------------
// filters
// ---------------------------------------------------------------------------

export function condToSql(table: TableInfo, cond: Cond): SqlFragment {
  if (cond.kind === "logic") {
    if (!cond.children.length) return { sql: "1=1", params: [] };
    const parts = cond.children.map((child) => condToSql(table, child));
    const joined = parts.map((p) => `(${p.sql})`).join(cond.op === "and" ? " AND " : " OR ");
    return {
      sql: cond.negated ? `NOT (${joined})` : joined,
      params: parts.flatMap((p) => p.params),
    };
  }

  const col = `${quote(table.name)}.${quote(assertColumn(table, cond.column))}`;
  let sql: string;
  const params: unknown[] = [];

  if (cond.op === "is") {
    sql =
      cond.value === "null" ? `${col} IS NULL` : cond.value === "true" ? `${col} IS 1` : `${col} IS 0`;
  } else if (cond.op === "in") {
    const values = cond.value as string[];
    if (!values.length) {
      sql = "0=1"; // IN () is a syntax error in SQLite; empty list matches nothing
    } else {
      sql = `${col} IN (${values.map(() => "?").join(", ")})`;
      params.push(...values);
    }
  } else {
    sql = `${col} ${OP_SQL[cond.op]} ?`;
    params.push(cond.value as string);
  }

  return { sql: cond.negated ? `NOT (${sql})` : sql, params };
}

export function filtersToSql(table: TableInfo, filters: Cond[]): SqlFragment {
  if (!filters.length) return { sql: "", params: [] };
  const parts = filters.map((f) => condToSql(table, f));
  return {
    sql: parts.map((p) => `(${p.sql})`).join(" AND "),
    params: parts.flatMap((p) => p.params),
  };
}

/** ANDs optional fragments (filters, RLS USING) into one WHERE clause. */
export function whereClause(...fragments: (SqlFragment | null)[]): SqlFragment {
  const present = fragments.filter((f): f is SqlFragment => Boolean(f?.sql));
  if (!present.length) return { sql: "", params: [] };
  return {
    sql: ` WHERE ${present.map((f) => `(${f.sql})`).join(" AND ")}`,
    params: present.flatMap((f) => f.params),
  };
}

// ---------------------------------------------------------------------------
// select list (vertical filtering + one-level embeds)
// ---------------------------------------------------------------------------

function expandColumns(table: TableInfo, items: (SelectColumn | SelectStar)[]): SelectColumn[] {
  const out: SelectColumn[] = [];
  for (const item of items) {
    if (item.kind === "star") {
      out.push(...table.columns.map((c) => ({ kind: "column" as const, name: c.name, alias: c.name })));
    } else {
      assertColumn(table, item.name);
      out.push(item);
    }
  }
  return out;
}

export interface ResolvedEmbed {
  alias: string;
  /** Whether the embedded value is a single object (to-one) or an array. */
  toOne: boolean;
}

/**
 * One embedded relation as a correlated subquery producing JSON text. The FK
 * is discovered from the introspected catalog:
 *   parent has FK → embed table  ⇒ to-one (object)
 *   embed table has FK → parent  ⇒ to-many (array)
 * The embedded table's own select RLS (`embedRls`) applies inside the
 * subquery, so an embed can never leak rows the caller couldn't select
 * directly. PGRST200 when no FK connects the two tables.
 */
export function embedToSql(
  parent: TableInfo,
  embed: SelectEmbed,
  embedTable: TableInfo,
  embedRls: SqlFragment | null,
): { fragment: SqlFragment; resolved: ResolvedEmbed } {
  const columns = expandColumns(embedTable, embed.columns);
  const jsonPairs = columns
    .map((c) => `'${c.alias.replaceAll("'", "''")}', ${quote(embedTable.name)}.${quote(c.name)}`)
    .join(", ");

  const toOneFk = parent.fks.find((f) => f.table === embedTable.name);
  const toManyFk = embedTable.fks.find((f) => f.table === parent.name);

  let joinSql: string;
  let toOne: boolean;
  if (toOneFk) {
    const to = toOneFk.to === "rowid" ? (embedTable.pk[0] ?? "rowid") : toOneFk.to;
    joinSql = `${quote(embedTable.name)}.${quote(to)} = ${quote(parent.name)}.${quote(toOneFk.from)}`;
    toOne = true;
  } else if (toManyFk) {
    const to = toManyFk.to === "rowid" ? (parent.pk[0] ?? "rowid") : toManyFk.to;
    joinSql = `${quote(embedTable.name)}.${quote(toManyFk.from)} = ${quote(parent.name)}.${quote(to)}`;
    toOne = false;
  } else {
    throw restErrors.unknownRelationship(parent.name, embed.table);
  }

  const rlsSql = embedRls ? ` AND (${embedRls.sql})` : "";
  const rlsParams = embedRls?.params ?? [];

  const sql = toOne
    ? `(SELECT json_object(${jsonPairs}) FROM ${quote(embedTable.name)} WHERE ${joinSql}${rlsSql} LIMIT 1) AS ${quote(embed.alias)}`
    : `(SELECT json_group_array(json_object(${jsonPairs})) FROM ${quote(embedTable.name)} WHERE ${joinSql}${rlsSql}) AS ${quote(embed.alias)}`;

  return {
    fragment: { sql, params: rlsParams },
    resolved: { alias: embed.alias, toOne },
  };
}

export interface SelectList {
  sql: string;
  params: unknown[];
  embeds: ResolvedEmbed[];
}

export function selectList(
  table: TableInfo,
  items: SelectItem[],
  embedParts: Map<SelectEmbed, { fragment: SqlFragment; resolved: ResolvedEmbed }>,
): SelectList {
  const pieces: string[] = [];
  const params: unknown[] = [];
  const embeds: ResolvedEmbed[] = [];

  for (const item of items) {
    if (item.kind === "star") {
      pieces.push(`${quote(table.name)}.*`);
    } else if (item.kind === "column") {
      assertColumn(table, item.name);
      pieces.push(
        item.alias === item.name
          ? `${quote(table.name)}.${quote(item.name)}`
          : `${quote(table.name)}.${quote(item.name)} AS ${quote(item.alias)}`,
      );
    } else {
      const part = embedParts.get(item);
      if (!part) throw restErrors.unknownRelationship(table.name, item.table);
      pieces.push(part.fragment.sql);
      params.push(...part.fragment.params);
      embeds.push(part.resolved);
    }
  }

  return { sql: pieces.join(", "), params, embeds };
}

// ---------------------------------------------------------------------------
// order / limit
// ---------------------------------------------------------------------------

export function orderClause(table: TableInfo, order: OrderTerm[]): string {
  if (!order.length) return "";
  const terms = order.map((t) => {
    const col = `${quote(table.name)}.${quote(assertColumn(table, t.column))}`;
    const dir = t.desc ? "DESC" : "ASC";
    const nulls =
      t.nullsFirst === undefined ? "" : t.nullsFirst ? " NULLS FIRST" : " NULLS LAST";
    return `${col} ${dir}${nulls}`;
  });
  return ` ORDER BY ${terms.join(", ")}`;
}

// ---------------------------------------------------------------------------
// writes
// ---------------------------------------------------------------------------

export interface InsertPlan {
  sql: string;
  params: unknown[];
  columns: string[];
}

/**
 * INSERT for one or many rows. Column set is the union across rows; a row
 * missing a key binds NULL for it (the column's DEFAULT would need per-row
 * VALUES shapes SQLite cannot express in one statement).
 */
export function buildInsert(
  table: TableInfo,
  rows: Record<string, unknown>[],
  opts: {
    returning: boolean;
    onConflict?: string[];
    resolution?: "merge-duplicates" | "ignore-duplicates";
  },
): InsertPlan {
  if (!rows.length) throw restErrors.invalidBody("empty request body");

  const columns = [...new Set(rows.flatMap((r) => Object.keys(r)))];
  if (!columns.length) throw restErrors.invalidBody("all rows are empty objects");
  for (const c of columns) assertColumn(table, c);

  const placeholders = rows.map(() => `(${columns.map(() => "?").join(", ")})`).join(", ");
  const params = rows.flatMap((r) => columns.map((c) => bindable(r[c])));

  let conflict = "";
  if (opts.resolution) {
    const target = opts.onConflict?.length ? opts.onConflict : table.pk;
    if (!target.length) {
      throw restErrors.parse("upsert requires on_conflict columns or a primary key");
    }
    for (const c of target) assertColumn(table, c);
    const targetSql = target.map(quote).join(", ");
    if (opts.resolution === "ignore-duplicates") {
      conflict = ` ON CONFLICT (${targetSql}) DO NOTHING`;
    } else {
      const updatable = columns.filter((c) => !target.includes(c));
      conflict = updatable.length
        ? ` ON CONFLICT (${targetSql}) DO UPDATE SET ${updatable
            .map((c) => `${quote(c)} = excluded.${quote(c)}`)
            .join(", ")}`
        : ` ON CONFLICT (${targetSql}) DO NOTHING`;
    }
  }

  const returning = opts.returning ? ` RETURNING *` : "";
  return {
    sql: `INSERT INTO ${quote(table.name)} (${columns.map(quote).join(", ")}) VALUES ${placeholders}${conflict}${returning}`,
    params,
    columns,
  };
}

export function buildUpdate(
  table: TableInfo,
  sets: Record<string, unknown>,
  where: SqlFragment,
  returning: boolean,
): SqlFragment {
  const columns = Object.keys(sets);
  if (!columns.length) throw restErrors.invalidBody("empty request body");
  for (const c of columns) assertColumn(table, c);

  const setSql = columns.map((c) => `${quote(c)} = ?`).join(", ");
  return {
    sql: `UPDATE ${quote(table.name)} SET ${setSql}${where.sql}${returning ? " RETURNING *" : ""}`,
    params: [...columns.map((c) => bindable(sets[c])), ...where.params],
  };
}

export function buildDelete(table: TableInfo, where: SqlFragment, returning: boolean): SqlFragment {
  return {
    sql: `DELETE FROM ${quote(table.name)}${where.sql}${returning ? " RETURNING *" : ""}`,
    params: where.params,
  };
}
