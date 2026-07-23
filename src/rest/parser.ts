/**
 * PostgREST query-string grammar, the subset postgrest-js emits.
 *
 * Wire compatibility note: everything here parses what supabase-js sends —
 * `select=` vertical filtering with aliases and one-level embeds, horizontal
 * filters (`col=op.value`), `or=`/`and=` logic trees, `order=`, `limit=`,
 * `offset=`, `on_conflict=`. Unsupported grammar (casts, nested embeds,
 * aggregates, fts) fails loudly with PGRST100 rather than misreading.
 */

import { restErrors } from "./errors";

export interface SelectColumn {
  kind: "column";
  name: string;
  alias: string;
  star?: false;
}

export interface SelectStar {
  kind: "star";
}

export interface SelectEmbed {
  kind: "embed";
  /** Relation (table) name as written in the query. */
  table: string;
  alias: string;
  /** Inner vertical filter — columns or a single star, no deeper embeds. */
  columns: (SelectColumn | SelectStar)[];
}

export type SelectItem = SelectColumn | SelectStar | SelectEmbed;

export type FilterOp =
  | "eq"
  | "neq"
  | "gt"
  | "gte"
  | "lt"
  | "lte"
  | "like"
  | "ilike"
  | "is"
  | "in";

const FILTER_OPS = new Set<string>([
  "eq",
  "neq",
  "gt",
  "gte",
  "lt",
  "lte",
  "like",
  "ilike",
  "is",
  "in",
]);

export interface OpCond {
  kind: "op";
  column: string;
  op: FilterOp;
  /** `in` carries string[]; `is` carries "null" | "true" | "false". */
  value: string | string[];
  negated: boolean;
}

export interface LogicCond {
  kind: "logic";
  op: "and" | "or";
  negated: boolean;
  children: Cond[];
}

export type Cond = OpCond | LogicCond;

export interface OrderTerm {
  column: string;
  desc: boolean;
  /** undefined = database default (SQLite: nulls first ASC, last DESC). */
  nullsFirst?: boolean;
}

export interface ParsedQuery {
  select: SelectItem[];
  filters: Cond[];
  order: OrderTerm[];
  limit?: number;
  offset?: number;
  onConflict?: string[];
}

/** Params that are grammar, not column filters. */
const RESERVED = new Set(["select", "order", "limit", "offset", "on_conflict", "columns", "apikey"]);

/**
 * Splits on `sep` at paren-depth 0, honoring double-quoted segments — the
 * one splitting rule the whole grammar shares.
 */
function splitTop(input: string, sep: string): string[] {
  const parts: string[] = [];
  let depth = 0;
  let quoted = false;
  let current = "";
  for (const char of input) {
    if (quoted) {
      current += char;
      if (char === '"') quoted = false;
      continue;
    }
    if (char === '"') {
      quoted = true;
      current += char;
    } else if (char === "(") {
      depth++;
      current += char;
    } else if (char === ")") {
      depth--;
      current += char;
    } else if (char === sep && depth === 0) {
      parts.push(current);
      current = "";
    } else {
      current += char;
    }
  }
  parts.push(current);
  return parts.map((p) => p.trim()).filter((p) => p.length > 0);
}

function unquote(value: string): string {
  if (value.length >= 2 && value.startsWith('"') && value.endsWith('"')) {
    return value.slice(1, -1);
  }
  return value;
}

// ---------------------------------------------------------------------------
// select=
// ---------------------------------------------------------------------------

/** Column/table/alias tokens are plain SQL identifiers; nothing else is valid. */
const IDENT = /^[A-Za-z_][A-Za-z0-9_]*$/;

function parseSelectItem(item: string, topLevel: boolean): SelectItem {
  if (item === "*") return { kind: "star" };

  if (item.includes("::")) {
    throw restErrors.parse(`"${item}": casts are not supported`);
  }

  // alias:rest — the first colon separates the alias.
  let alias: string | null = null;
  let rest = item;
  const colon = item.indexOf(":");
  if (colon !== -1) {
    alias = item.slice(0, colon);
    rest = item.slice(colon + 1);
    // The alias is emitted as a SQL identifier (AS "alias"); reject anything
    // that is not a plain identifier so it can never reach SQL unquoted.
    if (!IDENT.test(alias)) {
      throw restErrors.parse(`"${alias}": invalid alias`);
    }
  }

  const paren = rest.indexOf("(");
  if (paren !== -1) {
    if (!rest.endsWith(")")) throw restErrors.parse(`unexpected "${item}" in select`);
    if (!topLevel) {
      throw restErrors.parse(`"${item}": embeds nested deeper than one level are not supported`);
    }
    const table = rest.slice(0, paren);
    const inner = rest.slice(paren + 1, -1);
    const columns = (inner.trim() === "" ? ["*"] : splitTop(inner, ",")).map((part) => {
      const parsed = parseSelectItem(part, false);
      // topLevel=false already rejects embeds; narrow for the type system.
      if (parsed.kind === "embed") throw restErrors.parse(`unexpected "${part}" in select`);
      return parsed;
    });
    return { kind: "embed", table, alias: alias ?? table, columns };
  }

  return { kind: "column", name: rest, alias: alias ?? rest };
}

export function parseSelect(raw: string | undefined): SelectItem[] {
  if (raw === undefined || raw.trim() === "") return [{ kind: "star" }];
  return splitTop(raw, ",").map((item) => parseSelectItem(item, true));
}

// ---------------------------------------------------------------------------
// filters
// ---------------------------------------------------------------------------

/** `(a,b,"c,d")` → ["a", "b", "c,d"] */
function parseInList(raw: string): string[] {
  if (!raw.startsWith("(") || !raw.endsWith(")")) {
    throw restErrors.parse(`failed to parse filter value "${raw}" — in expects (a,b,...)`);
  }
  return splitTop(raw.slice(1, -1), ",").map(unquote);
}

/** PostgREST like patterns use `*`; SQLite LIKE uses `%`. */
function likePattern(raw: string): string {
  return raw.replaceAll("*", "%");
}

/** One `[not.]op.value` condition body (shared by top-level and logic trees). */
function parseOpBody(column: string, body: string): OpCond {
  let negated = false;
  let rest = body;
  if (rest.startsWith("not.")) {
    negated = true;
    rest = rest.slice(4);
  }
  const dot = rest.indexOf(".");
  const op = dot === -1 ? rest : rest.slice(0, dot);
  const rawValue = dot === -1 ? "" : rest.slice(dot + 1);

  if (!FILTER_OPS.has(op)) {
    throw restErrors.parse(`unknown operator "${op}" in filter for "${column}"`);
  }

  if (op === "in") {
    return { kind: "op", column, op, value: parseInList(rawValue), negated };
  }
  if (op === "is") {
    if (!["null", "true", "false"].includes(rawValue)) {
      throw restErrors.parse(`"is" accepts only null, true or false, got "${rawValue}"`);
    }
    return { kind: "op", column, op, value: rawValue, negated };
  }
  if (op === "like" || op === "ilike") {
    return { kind: "op", column, op, value: likePattern(rawValue), negated };
  }
  return { kind: "op", column, op: op as FilterOp, value: rawValue, negated };
}

/** Cap on and=/or= tree nesting, so a crafted query cannot blow the stack. */
const MAX_LOGIC_DEPTH = 10;

/** One entry inside an or=/and= tree: `col.op.value` or `[not.]and(...)`/`[not.]or(...)`. */
function parseTreeCond(raw: string, depth: number): Cond {
  const nested = raw.match(/^(not\.)?(and|or)\((.*)\)$/s);
  if (nested) {
    if (depth >= MAX_LOGIC_DEPTH) {
      throw restErrors.parse("logic tree nested too deeply");
    }
    return {
      kind: "logic",
      op: nested[2] as "and" | "or",
      negated: Boolean(nested[1]),
      children: splitTop(nested[3] ?? "", ",").map((child) => parseTreeCond(child, depth + 1)),
    };
  }
  const dot = raw.indexOf(".");
  if (dot === -1) throw restErrors.parse(`failed to parse logic tree condition "${raw}"`);
  return parseOpBody(raw.slice(0, dot), raw.slice(dot + 1));
}

function parseLogicParam(op: "and" | "or", negated: boolean, raw: string): LogicCond {
  if (!raw.startsWith("(") || !raw.endsWith(")")) {
    throw restErrors.parse(`"${op}" expects a parenthesized group, got "${raw}"`);
  }
  return {
    kind: "logic",
    op,
    negated,
    children: splitTop(raw.slice(1, -1), ",").map((child) => parseTreeCond(child, 1)),
  };
}

// ---------------------------------------------------------------------------
// order=
// ---------------------------------------------------------------------------

function parseOrder(raw: string): OrderTerm[] {
  return splitTop(raw, ",").map((term) => {
    const parts = term.split(".");
    const column = parts[0] ?? "";
    let desc = false;
    let nullsFirst: boolean | undefined;
    for (const modifier of parts.slice(1)) {
      if (modifier === "asc") desc = false;
      else if (modifier === "desc") desc = true;
      else if (modifier === "nullsfirst") nullsFirst = true;
      else if (modifier === "nullslast") nullsFirst = false;
      else throw restErrors.parse(`unknown order modifier "${modifier}"`);
    }
    return { column, desc, nullsFirst };
  });
}

// ---------------------------------------------------------------------------
// entry point
// ---------------------------------------------------------------------------

function parseNonNegativeInt(name: string, raw: string): number {
  const n = Number(raw);
  if (!Number.isInteger(n) || n < 0) {
    throw restErrors.parse(`"${name}" must be a non-negative integer, got "${raw}"`);
  }
  return n;
}

/**
 * Parses the full query string. `queries` is Hono's `c.req.queries()` shape:
 * every param name mapped to all its values (filters repeat: `?age=gt.10&age=lt.20`).
 */
export function parseQuery(queries: Record<string, string[]>): ParsedQuery {
  const parsed: ParsedQuery = {
    select: parseSelect(queries.select?.[0]),
    filters: [],
    order: [],
  };

  for (const [key, values] of Object.entries(queries)) {
    for (const value of values) {
      if (key === "or") parsed.filters.push(parseLogicParam("or", false, value));
      else if (key === "and") parsed.filters.push(parseLogicParam("and", false, value));
      else if (key === "not.or") parsed.filters.push(parseLogicParam("or", true, value));
      else if (key === "not.and") parsed.filters.push(parseLogicParam("and", true, value));
      else if (key === "order") parsed.order = parseOrder(value);
      else if (key === "limit") parsed.limit = parseNonNegativeInt("limit", value);
      else if (key === "offset") parsed.offset = parseNonNegativeInt("offset", value);
      else if (key === "on_conflict") parsed.onConflict = value.split(",").map((s) => s.trim());
      else if (RESERVED.has(key)) continue;
      else parsed.filters.push(parseOpBody(key, value));
    }
  }

  return parsed;
}
