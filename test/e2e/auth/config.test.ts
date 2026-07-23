/**
 * /admin/v1/config — the service-role-gated runtime configuration surface.
 *
 * Everything goes over the public wire (plain fetch). The endpoint is not part
 * of supabase-js, so it is exercised like the other bespoke surfaces (oauth):
 * raw requests against the documented wire format.
 *
 * The suite always restores any override it sets, so it cannot leak state into
 * other suites sharing the database (they run with --test-concurrency=1).
 */
import { test } from "node:test";

import { BASE_URL, ANON, SERVICE, RUN_HEADERS, check } from "../helpers.ts";

const CONFIG_URL = `${BASE_URL}/admin/v1/config`;

function svcHeaders(extra: Record<string, string> = {}): Record<string, string> {
  return { apikey: SERVICE, "content-type": "application/json", ...RUN_HEADERS, ...extra };
}

async function setConfig(key: string, value: string): Promise<Response> {
  return fetch(CONFIG_URL, {
    method: "PUT",
    headers: svcHeaders(),
    body: JSON.stringify({ key, value }),
  });
}

async function deleteConfig(key: string): Promise<Response> {
  return fetch(`${CONFIG_URL}/${key}`, { method: "DELETE", headers: svcHeaders() });
}

async function listConfig(): Promise<{ config: { key: string; value: string | null; secret: boolean }[] }> {
  const res = await fetch(CONFIG_URL, { headers: svcHeaders() });
  return res.json() as Promise<{ config: { key: string; value: string | null; secret: boolean }[] }>;
}

async function settings(): Promise<{ disable_signup: boolean }> {
  const res = await fetch(`${BASE_URL}/auth/v1/settings`, {
    headers: { apikey: ANON, ...RUN_HEADERS },
  });
  return res.json() as Promise<{ disable_signup: boolean }>;
}

test("admin config", async (t) => {
  // --- gating -------------------------------------------------------------
  const noKey = await fetch(CONFIG_URL, { headers: { ...RUN_HEADERS } });
  await check(t, "no key is rejected", noKey.status === 401, `status=${noKey.status}`);

  const anonKey = await fetch(CONFIG_URL, { headers: { apikey: ANON, ...RUN_HEADERS } });
  await check(t, "anon key is forbidden", anonKey.status === 403, `status=${anonKey.status}`);

  const svcList = await fetch(CONFIG_URL, { headers: svcHeaders() });
  await check(t, "service role can list", svcList.status === 200, `status=${svcList.status}`);

  // --- non-secret round trip ---------------------------------------------
  const setName = await setConfig("MAILER_FROM_NAME", "Flares Test");
  await check(t, "service role can set a non-secret key", setName.status === 200,
    `status=${setName.status}`);

  const afterSet = await listConfig();
  const nameRow = afterSet.config.find((r) => r.key === "MAILER_FROM_NAME");
  await check(t, "non-secret value is readable back", nameRow?.value === "Flares Test",
    JSON.stringify(nameRow));
  await check(t, "non-secret key is not flagged secret", nameRow?.secret === false);

  // --- secret redaction ---------------------------------------------------
  await setConfig("SMS_AUTH_TOKEN", "super-secret-token");
  const afterSecret = await listConfig();
  const secretRow = afterSecret.config.find((r) => r.key === "SMS_AUTH_TOKEN");
  await check(t, "secret key is listed", Boolean(secretRow));
  await check(t, "secret value is never returned", secretRow?.value === null,
    JSON.stringify(secretRow));
  await check(t, "secret key is flagged", secretRow?.secret === true);

  // --- validation ---------------------------------------------------------
  const badKey = await setConfig("NOT_A_REAL_KEY", "x");
  await check(t, "unknown key is rejected", badKey.status === 400, `status=${badKey.status}`);

  const masterSecret = await setConfig("BETTER_AUTH_SECRET", "x");
  await check(t, "master secret is not overridable", masterSecret.status === 400,
    `status=${masterSecret.status}`);

  const badValue = await fetch(CONFIG_URL, {
    method: "PUT",
    headers: svcHeaders(),
    body: JSON.stringify({ key: "MAILER_FROM_NAME", value: 123 }),
  });
  await check(t, "non-string value is rejected", badValue.status === 400,
    `status=${badValue.status}`);

  // --- override takes effect without redeploy -----------------------------
  const settingsBefore = await settings();

  await setConfig("DISABLE_SIGNUP", "true");
  const settingsAfter = await settings();
  await check(t, "override changes live settings",
    settingsBefore.disable_signup === false && settingsAfter.disable_signup === true,
    `before=${settingsBefore.disable_signup} after=${settingsAfter.disable_signup}`);

  // --- delete reverts to env ---------------------------------------------
  const del = await deleteConfig("DISABLE_SIGNUP");
  await check(t, "delete succeeds", del.status === 200, `status=${del.status}`);
  const settingsReverted = await settings();
  await check(t, "delete reverts to env default", settingsReverted.disable_signup === false,
    `disable_signup=${settingsReverted.disable_signup}`);

  // Clean up remaining overrides so no state leaks to other suites.
  await deleteConfig("MAILER_FROM_NAME");
  await deleteConfig("SMS_AUTH_TOKEN");
  const cleaned = await listConfig();
  await check(t, "all overrides removed after cleanup",
    !cleaned.config.some((r) => ["MAILER_FROM_NAME", "SMS_AUTH_TOKEN"].includes(r.key)),
    JSON.stringify(cleaned.config));
});
