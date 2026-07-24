/**
 * /admin/v1/tables — service-role-gated schema introspection for the
 * dashboard's Supabase-style Table Editor.
 *
 * Raw fetch (not part of supabase-js), like the other bespoke admin surface.
 * Reuses the /rest/v1 suite's fixtures (`e2e_todos`, `e2e_projects`) as the
 * userland tables to introspect; asserts that internal Flares tables stay
 * hidden and that a table's columns/keys come back typed.
 */
import { execSync } from "node:child_process";
import { test } from "node:test";

import { BASE_URL, ANON, SERVICE, RUN_HEADERS, check } from "../helpers.ts";

const TABLES_URL = `${BASE_URL}/admin/v1/tables`;

function svcHeaders(extra: Record<string, string> = {}): Record<string, string> {
  return { apikey: SERVICE, ...RUN_HEADERS, ...extra };
}

interface ColumnDescription {
  name: string;
  type: string;
  pk: boolean;
  notnull: boolean;
  default: string | null;
}

interface ForeignKeyDescription {
  column: string;
  references: { table: string; column: string };
}

interface TableDescription {
  name: string;
  columns: ColumnDescription[];
  primaryKey: string[];
  foreignKeys: ForeignKeyDescription[];
}

function applyFixtures(): void {
  const config = process.env.FLARES_WRANGLER_CONFIG;
  const persist = process.env.FLARES_D1_PERSIST;
  const extra = [config && `-c ${config}`, persist && `--persist-to ${persist}`]
    .filter(Boolean)
    .join(" ");
  execSync(
    `pnpm exec wrangler d1 execute flares-auth --local --file=test/e2e/rest/fixtures.sql ${extra}`,
    { stdio: "pipe" },
  );
}

test("admin tables introspection", async (t) => {
  applyFixtures();

  // --- gating -------------------------------------------------------------
  const noKey = await fetch(TABLES_URL, { headers: { ...RUN_HEADERS } });
  await check(t, "no key is rejected", noKey.status === 401, `status=${noKey.status}`);

  const anonKey = await fetch(TABLES_URL, { headers: { apikey: ANON, ...RUN_HEADERS } });
  await check(t, "anon key is forbidden", anonKey.status === 403, `status=${anonKey.status}`);

  const anonOne = await fetch(`${TABLES_URL}/e2e_todos`, { headers: { apikey: ANON, ...RUN_HEADERS } });
  await check(t, "anon key is forbidden on describe", anonOne.status === 403, `status=${anonOne.status}`);

  // --- list hides internal tables, shows the fixtures ---------------------
  const listRes = await fetch(TABLES_URL, { headers: svcHeaders() });
  await check(t, "list returns 200", listRes.status === 200, `status=${listRes.status}`);
  const list = (await listRes.json()) as { tables: { name: string }[] };
  const names = list.tables.map((tbl) => tbl.name);

  await check(t, "list shows the fixture userland tables",
    names.includes("e2e_todos") && names.includes("e2e_projects"), JSON.stringify(names));
  await check(t, "list hides internal Flares tables",
    !names.some((n) => ["user", "session", "rest_policy", "config", "d1_migrations"].includes(n)),
    JSON.stringify(names));
  await check(t, "list hides sqlite_* internals",
    !names.some((n) => n.startsWith("sqlite_") || n.startsWith("_cf_")), JSON.stringify(names));
  await check(t, "list is sorted by name",
    [...names].sort((a, b) => a.localeCompare(b)).join(",") === names.join(","), JSON.stringify(names));

  // --- describe one table returns typed columns + pk + fks ----------------
  const descRes = await fetch(`${TABLES_URL}/e2e_todos`, { headers: svcHeaders() });
  await check(t, "describe returns 200", descRes.status === 200, `status=${descRes.status}`);
  const desc = (await descRes.json()) as TableDescription;

  await check(t, "describe echoes the table name", desc.name === "e2e_todos");
  await check(t, "primaryKey is [id]",
    Array.isArray(desc.primaryKey) && desc.primaryKey.length === 1 && desc.primaryKey[0] === "id",
    JSON.stringify(desc.primaryKey));

  const byName = new Map(desc.columns.map((c) => [c.name, c]));
  const id = byName.get("id");
  await check(t, "id column is pk with a type",
    !!id && id.pk === true && typeof id.type === "string" && id.type.length > 0,
    JSON.stringify(id));
  await check(t, "id column is not flagged pk on others",
    desc.columns.filter((c) => c.pk).length === 1, JSON.stringify(desc.columns));

  const userId = byName.get("user_id");
  await check(t, "user_id is NOT NULL and not pk",
    !!userId && userId.notnull === true && userId.pk === false, JSON.stringify(userId));

  const done = byName.get("done");
  await check(t, "done carries its default",
    !!done && done.default !== null && String(done.default).includes("0"), JSON.stringify(done));

  await check(t, "columns carry the notnull/default shape",
    desc.columns.every((c) =>
      typeof c.name === "string" &&
      typeof c.type === "string" &&
      typeof c.pk === "boolean" &&
      typeof c.notnull === "boolean" &&
      (c.default === null || typeof c.default === "string")),
    JSON.stringify(desc.columns));

  await check(t, "foreignKeys expose project_id -> e2e_projects(id)",
    desc.foreignKeys.some((fk) =>
      fk.column === "project_id" &&
      fk.references.table === "e2e_projects" &&
      fk.references.column === "id"),
    JSON.stringify(desc.foreignKeys));

  // --- 404 on hidden + missing tables -------------------------------------
  const hidden = await fetch(`${TABLES_URL}/rest_policy`, { headers: svcHeaders() });
  await check(t, "describe of an internal table is 404", hidden.status === 404, `status=${hidden.status}`);

  const missing = await fetch(`${TABLES_URL}/nope_does_not_exist`, { headers: svcHeaders() });
  await check(t, "describe of a missing table is 404", missing.status === 404, `status=${missing.status}`);

  const sqliteInternal = await fetch(`${TABLES_URL}/sqlite_master`, { headers: svcHeaders() });
  await check(t, "describe of sqlite_master is 404", sqliteInternal.status === 404,
    `status=${sqliteInternal.status}`);
});
