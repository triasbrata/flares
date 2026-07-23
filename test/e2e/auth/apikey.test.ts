/**
 * API-key gate: requests without or with a wrong apikey are rejected, the
 * anon key is accepted, and the public exceptions (JWKS, emailed links) stay
 * reachable without one.
 */
import { test } from "node:test";
import { check, BASE_URL, ANON, RUN_HEADERS } from "../helpers.ts";

test("apikey", async (t) => {
  const noKey = await fetch(`${BASE_URL}/auth/v1/settings`);
  await check(t, "a request without an apikey is rejected", noKey.status === 401, `status=${noKey.status}`);

  const badKey = await fetch(`${BASE_URL}/auth/v1/settings`, { headers: { apikey: "nope" } });
  await check(t, "a wrong apikey is rejected", badKey.status === 401, `status=${badKey.status}`);

  const goodKey = await fetch(`${BASE_URL}/auth/v1/settings`, { headers: { apikey: ANON } });
  await check(t, "the anon key is accepted", goodKey.status === 200, `status=${goodKey.status}`);

  const jwksPublic = await fetch(`${BASE_URL}/auth/v1/.well-known/jwks.json`);
  await check(t, "JWKS stays publicly readable", jwksPublic.status === 200, `status=${jwksPublic.status}`);

  const verifyPublic = await fetch(`${BASE_URL}/auth/v1/verify?token=bogus&type=magiclink`, {
    redirect: "manual",
    headers: RUN_HEADERS,
  });
  await check(t, "emailed links work without an apikey", verifyPublic.status === 302,
    `status=${verifyPublic.status}`);
});
