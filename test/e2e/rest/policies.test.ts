/**
 * /admin/v1/policies — service-role-gated CRUD over the `rest_policy` table,
 * the wire replacement for hand-running SQL against D1 to manage RLS.
 *
 * Raw fetch (not part of supabase-js), like the other bespoke admin surface.
 * The live-effect check drives /rest/v1 through supabase-js to prove a policy
 * created over the wire changes what the REST surface returns immediately.
 * Every policy created here is deleted again so no state leaks into rest.test.ts
 * (suites run with --test-concurrency=1).
 */
import { execSync } from "node:child_process";
import { test } from "node:test";

import { BASE_URL, ANON, SERVICE, RUN_HEADERS, client, serviceClient, check } from "../helpers.ts";

const POLICIES_URL = `${BASE_URL}/admin/v1/policies`;

function svcHeaders(extra: Record<string, string> = {}): Record<string, string> {
  return { apikey: SERVICE, "content-type": "application/json", ...RUN_HEADERS, ...extra };
}

interface PolicyJson {
  id: number;
  name: string | null;
  table: string;
  operation: string;
  roles: string;
  using: string | null;
  check: string | null;
}

async function createPolicy(body: unknown): Promise<Response> {
  return fetch(POLICIES_URL, { method: "POST", headers: svcHeaders(), body: JSON.stringify(body) });
}

async function listPolicies(table?: string): Promise<PolicyJson[]> {
  const url = table ? `${POLICIES_URL}?table=${table}` : POLICIES_URL;
  const res = await fetch(url, { headers: svcHeaders() });
  const json = (await res.json()) as { policies: PolicyJson[] };
  return json.policies;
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

test("admin policies", async (t) => {
  applyFixtures();

  // --- gating -------------------------------------------------------------
  const noKey = await fetch(POLICIES_URL, { headers: { ...RUN_HEADERS } });
  await check(t, "no key is rejected", noKey.status === 401, `status=${noKey.status}`);

  const anonKey = await fetch(POLICIES_URL, { headers: { apikey: ANON, ...RUN_HEADERS } });
  await check(t, "anon key is forbidden", anonKey.status === 403, `status=${anonKey.status}`);

  // --- list shows the fixture policies ------------------------------------
  const fixture = await listPolicies("e2e_todos");
  await check(t, "list?table returns the fixture policies", fixture.length === 4,
    `got ${fixture.length}`);
  await check(t, "wire shape uses using/check vocabulary",
    fixture.every((p) => "using" in p && "check" in p && p.table === "e2e_todos"));

  // --- validation ---------------------------------------------------------
  const badOp = await createPolicy({ table: "e2e_todos", operation: "upsert", using: "1=1" });
  await check(t, "unknown operation is 400", badOp.status === 400, `status=${badOp.status}`);

  const badTable = await createPolicy({ table: "rest_policy", operation: "select", using: "1=1" });
  await check(t, "internal table is 400", badTable.status === 400, `status=${badTable.status}`);

  const noExpr = await createPolicy({ table: "e2e_todos", operation: "select" });
  await check(t, "missing using and check is 400", noExpr.status === 400, `status=${noExpr.status}`);

  const jwtExpr = await createPolicy({
    table: "e2e_todos", operation: "select", using: "auth.jwt() IS NOT NULL",
  });
  await check(t, "auth.jwt() in expression is 400", jwtExpr.status === 400,
    `status=${jwtExpr.status}`);

  const smuggle = await createPolicy({
    table: "e2e_todos", operation: "select", using: "1=1; DROP TABLE e2e_todos",
  });
  await check(t, "';' in expression is 400", smuggle.status === 400, `status=${smuggle.status}`);

  // --- create + live effect on /rest/v1 -----------------------------------
  const seed = await serviceClient().from("e2e_todos").insert([
    { user_id: "policy-suite", title: "open", done: false },
    { user_id: "policy-suite", title: "closed", done: true },
  ]).select();
  await check(t, "service seeds rows", seed.data?.length === 2, seed.error?.message);

  const before = await client().from("e2e_todos").select();
  await check(t, "anon sees nothing before the policy",
    !before.error && before.data?.length === 0, JSON.stringify(before));

  const created = await createPolicy({
    name: "todos: anon sees open",
    table: "e2e_todos",
    operation: "select",
    roles: "anon",
    using: "done = 0",
  });
  await check(t, "create returns 201", created.status === 201, `status=${created.status}`);
  const policy = (await created.json()) as PolicyJson;
  await check(t, "created policy echoes fields",
    policy.id > 0 && policy.table === "e2e_todos" && policy.using === "done = 0");

  const after = await client().from("e2e_todos").select();
  await check(t, "anon now sees only open todos",
    !after.error && after.data?.length === 1 && (after.data![0] as { title: string }).title === "open",
    JSON.stringify(after));

  // --- patch --------------------------------------------------------------
  const patched = await fetch(`${POLICIES_URL}/${policy.id}`, {
    method: "PATCH",
    headers: svcHeaders(),
    body: JSON.stringify({ using: "done = 1" }),
  });
  await check(t, "patch returns the updated row",
    patched.status === 200 && ((await patched.json()) as PolicyJson).using === "done = 1");

  const flipped = await client().from("e2e_todos").select();
  await check(t, "patched policy takes effect",
    !flipped.error && flipped.data?.length === 1 && (flipped.data![0] as { title: string }).title === "closed",
    JSON.stringify(flipped));

  const patchMissing = await fetch(`${POLICIES_URL}/999999`, {
    method: "PATCH",
    headers: svcHeaders(),
    body: JSON.stringify({ roles: "anon" }),
  });
  await check(t, "patch of missing id is 404", patchMissing.status === 404,
    `status=${patchMissing.status}`);

  // --- delete -------------------------------------------------------------
  const deleted = await fetch(`${POLICIES_URL}/${policy.id}`, {
    method: "DELETE", headers: svcHeaders(),
  });
  await check(t, "delete returns ok", deleted.status === 200, `status=${deleted.status}`);

  const goneAgain = await client().from("e2e_todos").select();
  await check(t, "anon sees nothing after delete",
    !goneAgain.error && goneAgain.data?.length === 0, JSON.stringify(goneAgain));

  const deleteMissing = await fetch(`${POLICIES_URL}/${policy.id}`, {
    method: "DELETE", headers: svcHeaders(),
  });
  await check(t, "delete of missing id is 404", deleteMissing.status === 404,
    `status=${deleteMissing.status}`);

  // --- cleanup ------------------------------------------------------------
  await serviceClient().from("e2e_todos").delete().eq("user_id", "policy-suite");
});
