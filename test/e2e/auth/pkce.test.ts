/**
 * PKCE exchange errors and the OAuth error envelope, plus rejection of an
 * unknown grant_type.
 */
import { test } from "node:test";
import { check, BASE_URL, ANON } from "../helpers.ts";

test("pkce", async (t) => {
  const badCode = await fetch(`${BASE_URL}/auth/v1/token?grant_type=pkce`, {
    method: "POST",
    headers: { apikey: ANON, "content-type": "application/json" },
    body: JSON.stringify({ auth_code: "nonexistent", code_verifier: "whatever" }),
  });
  await check(t, "an unknown auth_code is rejected", badCode.status === 400, `status=${badCode.status}`);
  const badCodeBody: any = await badCode.json();
  await check(t, "PKCE errors use the OAuth envelope", badCodeBody.error === "invalid_grant",
    JSON.stringify(badCodeBody));

  const noGrant = await fetch(`${BASE_URL}/auth/v1/token?grant_type=wat`, {
    method: "POST",
    headers: { apikey: ANON, "content-type": "application/json" },
    body: JSON.stringify({}),
  });
  await check(t, "an unknown grant_type is rejected", noGrant.status === 400, `status=${noGrant.status}`);
});
