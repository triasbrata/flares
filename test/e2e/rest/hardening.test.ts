/**
 * /rest/v1 hardening: the parser must refuse identifier injection through a
 * `select` alias and reject pathologically deep logic trees, rather than
 * letting either reach SQL. Raw fetch is used because supabase-js would never
 * emit these — the threat is a caller crafting requests by hand.
 */
import { execSync } from "node:child_process";
import { test } from "node:test";

import { BASE_URL, ANON, SERVICE, RUN_HEADERS, check } from "../helpers.ts";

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

function get(query: string, key = SERVICE): Promise<Response> {
  return fetch(`${BASE_URL}/rest/v1/e2e_projects?${query}`, {
    headers: { apikey: key, Authorization: `Bearer ${key}`, ...RUN_HEADERS },
  });
}

test("rest hardening", async (t) => {
  applyFixtures();

  // An alias carrying a double-quote would break out of `AS "alias"` if it
  // reached SQL unescaped. The parser must reject it as a bad alias (400),
  // never 200 (injection succeeded) and never 500 (a raw SQLite error).
  const injected = await get(`select=${encodeURIComponent('evil":name')}`);
  await check(t, "quoted alias is rejected, not executed", injected.status === 400,
    `status=${injected.status}`);

  // A deeply nested logic tree must be refused before it can recurse the parser
  // into a stack overflow.
  const deep = `${"or=(".repeat(40)}id.eq.1${")".repeat(40)}`;
  const nested = await get(deep);
  await check(t, "over-deep logic tree is rejected", nested.status === 400,
    `status=${nested.status}`);

  // A normal alias still works — the guard rejects only invalid identifiers.
  const ok = await get(`select=${encodeURIComponent("label:name")}&limit=1`);
  await check(t, "valid alias still works", ok.status === 200, `status=${ok.status}`);

  // An unexpected server fault would surface as a raw message; confirm the
  // generic body is what a 500 would carry (none expected here, but assert the
  // injection attempt did not leak SQLite internals).
  const body = await injected.text();
  await check(t, "no SQLite internals leaked", !/syntax error|SQLITE_|no such/i.test(body), body);
});
