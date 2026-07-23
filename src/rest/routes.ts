/**
 * PostgREST-shaped REST surface: /rest/v1/:table with RLS, the wire format
 * supabase-js' `.from()` speaks. See parser.ts for the supported grammar,
 * rls.ts for how policies are enforced, introspect.ts for table discovery.
 */

import { Hono, type Context } from "hono";

import { createAuth, createDb, type Auth } from "../auth";
import type { Env } from "../env";
import { resolveConfig } from "../lib/config";
import { restErrors } from "./errors";
import { tableInfo, type TableInfo } from "./introspect";
import { parseQuery, type ParsedQuery, type SelectEmbed } from "./parser";
import {
  checkFragment,
  checkPolicies,
  resolveRestAuth,
  usingFragment,
  type RestAuthContext,
} from "./rls";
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
} from "./sql";

type Vars = { auth: Auth; restAuth: RestAuthContext; cfg: Env };

/** PostgREST's max-rows: the hard cap on rows a single GET may return. */
const DEFAULT_MAX_ROWS = 1000;

export const rest = new Hono<{ Bindings: Env; Variables: Vars }>();

// Errors here must render the PostgREST envelope, not the GoTrue one — the
// app-level onError in src/index.ts switches on the /rest/v1 path prefix
// (Hono ignores a sub-app's own onError once mounted with .route()).

rest.use("*", async (c, next) => {
  // /rest/v1 is mounted outside the /auth/v1 config middleware, so resolve here.
  const cfg = await resolveConfig(c.env, createDb(c.env));
  const auth = createAuth(cfg);
  c.set("cfg", cfg);
  c.set("auth", auth);
  c.set("restAuth", await resolveRestAuth(cfg, c, auth));
  await next();
});

interface Prefer {
  representation: boolean;
  countExact: boolean;
  resolution?: "merge-duplicates" | "ignore-duplicates";
}

function parsePrefer(c: { req: { header(name: string): string | undefined } }): Prefer {
  const raw = (c.req.header("prefer") ?? "").toLowerCase();
  const parts = raw.split(",").map((s) => s.trim());
  return {
    representation: parts.includes("return=representation"),
    countExact: parts.includes("count=exact"),
    resolution: parts.includes("resolution=merge-duplicates")
      ? "merge-duplicates"
      : parts.includes("resolution=ignore-duplicates")
        ? "ignore-duplicates"
        : undefined,
  };
}

function wantsSingle(c: { req: { header(name: string): string | undefined } }): boolean {
  return (c.req.header("accept") ?? "").includes("vnd.pgrst.object");
}

async function requireTable(db: D1Database, name: string): Promise<TableInfo> {
  const info = await tableInfo(db, name);
  if (!info) throw restErrors.unknownTable(name);
  return info;
}

/**
 * Resolves each embed in the select list: introspects the embedded table and
 * compiles its correlated subquery with the embedded table's own select RLS.
 * Hidden/unknown tables surface as PGRST200, same as a missing FK.
 */
async function resolveEmbeds(
  c: { env: Env },
  parent: TableInfo,
  query: ParsedQuery,
  auth: RestAuthContext,
) {
  const db = createDb(c.env);
  const parts = new Map<SelectEmbed, ReturnType<typeof embedToSql>>();
  for (const item of query.select) {
    if (item.kind !== "embed") continue;
    const embedTable = await tableInfo(c.env.DB, item.table);
    if (!embedTable) throw restErrors.unknownRelationship(parent.name, item.table);
    const rls = await usingFragment(db, embedTable.name, "select", auth);
    parts.set(item, embedToSql(parent, item, embedTable, rls));
  }
  return parts;
}

/** Embedded values come back as JSON text; decode them in place. */
function decodeEmbeds(rows: Record<string, unknown>[], embeds: ResolvedEmbed[]): void {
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

/**
 * Shapes a representation response: `.single()` unwraps exactly one row (406
 * PGRST116 otherwise), everything else returns the array.
 */
function respondRows(
  c: Context<{ Bindings: Env; Variables: Vars }>,
  rows: Record<string, unknown>[],
  status: 200 | 201,
): Response {
  if (wantsSingle(c)) {
    if (rows.length !== 1) throw restErrors.singularity(rows.length);
    return c.json(rows[0], status);
  }
  return c.json(rows, status);
}

/** Vertical-filters write representations through the `select` param. */
function projectRows(
  table: TableInfo,
  query: ParsedQuery,
  rows: Record<string, unknown>[],
): Record<string, unknown>[] {
  const items = query.select;
  if (items.some((i) => i.kind === "embed")) {
    throw restErrors.parse("embedded resources are not supported in mutation responses");
  }
  if (items.length === 1 && items[0]!.kind === "star") return rows;

  return rows.map((row) => {
    const out: Record<string, unknown> = {};
    for (const item of items) {
      if (item.kind === "star") {
        Object.assign(out, row);
      } else if (item.kind === "column") {
        out[item.alias] = row[item.name];
      }
    }
    return out;
  });
}

// ---------------------------------------------------------------------------
// rpc — no SQL functions exist on D1; answer like PostgREST with none defined
// ---------------------------------------------------------------------------

rest.all("/rpc/:fn", (c) => {
  throw restErrors.unknownFunction(c.req.param("fn"));
});

// ---------------------------------------------------------------------------
// GET / HEAD — read
// ---------------------------------------------------------------------------

rest.on(["GET", "HEAD"], "/:table", async (c) => {
  const table = await requireTable(c.env.DB, c.req.param("table"));
  const query = parseQuery(c.req.queries());
  const auth = c.get("restAuth");
  const db = createDb(c.env);

  const rls = await usingFragment(db, table.name, "select", auth);
  const embedParts = await resolveEmbeds(c, table, query, auth);
  const list = selectList(table, query.select, embedParts);
  const filters = filtersToSql(table, query.filters);
  const where = whereClause(filters.sql ? filters : null, rls);

  const maxRows = Number(c.var.cfg.REST_MAX_ROWS ?? DEFAULT_MAX_ROWS);
  const limit = Math.min(query.limit ?? maxRows, maxRows);
  const offset = query.offset ?? 0;

  const sql = `SELECT ${list.sql} FROM "${table.name}"${where.sql}${orderClause(table, query.order)} LIMIT ? OFFSET ?`;
  const params = [...list.params, ...where.params, limit, offset];

  const result = await c.env.DB.prepare(sql)
    .bind(...params)
    .all<Record<string, unknown>>();
  const rows = result.results;
  decodeEmbeds(rows, list.embeds);

  let total: number | null = null;
  if (parsePrefer(c).countExact) {
    const countSql = `SELECT COUNT(*) AS n FROM "${table.name}"${where.sql}`;
    const count = await c.env.DB.prepare(countSql)
      .bind(...where.params)
      .first<{ n: number }>();
    total = count?.n ?? 0;
  }

  const rangeEnd = rows.length ? offset + rows.length - 1 : null;
  c.header(
    "content-range",
    `${rangeEnd === null ? "*" : `${offset}-${rangeEnd}`}/${total ?? "*"}`,
  );

  if (c.req.method === "HEAD") return c.body(null, 200);
  return respondRows(c, rows, 200);
});

// ---------------------------------------------------------------------------
// POST — insert / upsert
// ---------------------------------------------------------------------------

rest.post("/:table", async (c) => {
  const table = await requireTable(c.env.DB, c.req.param("table"));
  const query = parseQuery(c.req.queries());
  const auth = c.get("restAuth");
  const prefer = parsePrefer(c);

  let body: unknown;
  try {
    body = await c.req.json();
  } catch {
    throw restErrors.invalidBody("could not parse JSON body");
  }
  const rows = (Array.isArray(body) ? body : [body]) as Record<string, unknown>[];
  if (rows.some((r) => typeof r !== "object" || r === null || Array.isArray(r))) {
    throw restErrors.invalidBody("expected a JSON object or an array of objects");
  }

  // WITH CHECK, evaluated per candidate row before anything is written. The
  // overlay substitutes every column of the table, so absent keys check as
  // the NULL the insert will write.
  if (auth.role !== "service_role") {
    const policies = await checkPolicies(createDb(c.env), table.name, "insert", auth);
    for (const row of rows) {
      const overlay = new Map(table.columns.map((col) => [col.name, row[col.name] ?? null]));
      const check = checkFragment(table.name, policies, auth, overlay);
      if (check) {
        const ok = await c.env.DB.prepare(`SELECT (${check.sql}) AS ok`)
          .bind(...check.params)
          .first<{ ok: number | null }>();
        if (!ok?.ok) throw restErrors.rlsViolation(table.name);
      }
    }
  }

  const wantRepresentation = prefer.representation || wantsSingle(c);
  const plan = buildInsert(table, rows, {
    returning: wantRepresentation,
    onConflict: query.onConflict,
    resolution: prefer.resolution,
  });

  const result = await c.env.DB.prepare(plan.sql)
    .bind(...plan.params)
    .all<Record<string, unknown>>();

  if (!wantRepresentation) return c.body(null, 201);
  return respondRows(c, projectRows(table, query, result.results), 201);
});

// ---------------------------------------------------------------------------
// PATCH — update
// ---------------------------------------------------------------------------

rest.patch("/:table", async (c) => {
  const table = await requireTable(c.env.DB, c.req.param("table"));
  const query = parseQuery(c.req.queries());
  const auth = c.get("restAuth");
  const prefer = parsePrefer(c);
  const db = createDb(c.env);

  let sets: unknown;
  try {
    sets = await c.req.json();
  } catch {
    throw restErrors.invalidBody("could not parse JSON body");
  }
  if (typeof sets !== "object" || sets === null || Array.isArray(sets)) {
    throw restErrors.invalidBody("expected a JSON object");
  }

  const filters = filtersToSql(table, query.filters);
  const rls = await usingFragment(db, table.name, "update", auth);
  const where = whereClause(filters.sql ? filters : null, rls);

  // WITH CHECK against the post-update rows: assigned columns are overlaid
  // with their new values, untouched columns evaluate against the stored row.
  // A single violating row rejects the whole statement, like Postgres.
  if (auth.role !== "service_role") {
    const policies = await checkPolicies(db, table.name, "update", auth);
    const usable = policies.some((p) => p.checkExpr ?? p.usingExpr);
    if (usable) {
      const overlay = new Map(
        Object.entries(sets as Record<string, unknown>).map(([k, v]) => [k, v]),
      );
      const check = checkFragment(table.name, policies, auth, overlay);
      if (check) {
        const violating = await c.env.DB.prepare(
          `SELECT COUNT(*) AS n FROM "${table.name}"${where.sql}${where.sql ? " AND" : " WHERE"} NOT (${check.sql})`,
        )
          .bind(...where.params, ...check.params)
          .first<{ n: number }>();
        if (violating?.n) throw restErrors.rlsViolation(table.name);
      }
    }
  }

  const wantRepresentation = prefer.representation || wantsSingle(c);
  const plan = buildUpdate(table, sets as Record<string, unknown>, where, wantRepresentation);
  const result = await c.env.DB.prepare(plan.sql)
    .bind(...plan.params)
    .all<Record<string, unknown>>();

  if (!wantRepresentation) return c.body(null, 204);
  return respondRows(c, projectRows(table, query, result.results), 200);
});

// ---------------------------------------------------------------------------
// DELETE
// ---------------------------------------------------------------------------

rest.delete("/:table", async (c) => {
  const table = await requireTable(c.env.DB, c.req.param("table"));
  const query = parseQuery(c.req.queries());
  const auth = c.get("restAuth");
  const prefer = parsePrefer(c);

  const filters = filtersToSql(table, query.filters);
  const rls = await usingFragment(createDb(c.env), table.name, "delete", auth);
  const where = whereClause(filters.sql ? filters : null, rls);

  const wantRepresentation = prefer.representation || wantsSingle(c);
  const plan = buildDelete(table, where, wantRepresentation);
  const result = await c.env.DB.prepare(plan.sql)
    .bind(...plan.params)
    .all<Record<string, unknown>>();

  if (!wantRepresentation) return c.body(null, 204);
  return respondRows(c, projectRows(table, query, result.results), 200);
});
