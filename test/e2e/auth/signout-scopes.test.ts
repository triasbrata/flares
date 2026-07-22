/**
 * Sign-out scopes: local ends only its own session, others keeps the caller,
 * global ends everything.
 */
import { test } from "node:test";
import { client, check, BASE_URL, ANON } from "../helpers.ts";
import type { Session } from "@supabase/supabase-js";

test("signout-scopes", async (t) => {
  const scopeEmail = `scope-${crypto.randomUUID()}@example.com`;
  const scopePassword = "scope-test-password";
  await client().auth.signUp({ email: scopeEmail, password: scopePassword });

  async function freshSession(): Promise<Session> {
    const res = await client().auth.signInWithPassword({
      email: scopeEmail,
      password: scopePassword,
    });
    return res.data.session!;
  }

  const sessionA = await freshSession();
  const sessionB = await freshSession();

  const localOut = await fetch(`${BASE_URL}/auth/v1/logout?scope=local`, {
    method: "POST",
    headers: { apikey: ANON, authorization: `Bearer ${sessionA.access_token}` },
  });
  await check(t, "scope=local returns 204", localOut.status === 204, `status=${localOut.status}`);

  const aAfterLocal = await client().auth.refreshSession({ refresh_token: sessionA.refresh_token });
  await check(t, "scope=local ends its own session", Boolean(aAfterLocal.error));
  const bAfterLocal = await client().auth.refreshSession({ refresh_token: sessionB.refresh_token });
  await check(t, "scope=local leaves other sessions alone", !bAfterLocal.error, bAfterLocal.error?.message);

  const sessionC = await freshSession();
  const liveB = bAfterLocal.data.session!;

  const othersOut = await fetch(`${BASE_URL}/auth/v1/logout?scope=others`, {
    method: "POST",
    headers: { apikey: ANON, authorization: `Bearer ${sessionC.access_token}` },
  });
  await check(t, "scope=others returns 204", othersOut.status === 204, `status=${othersOut.status}`);

  const bAfterOthers = await client().auth.refreshSession({ refresh_token: liveB.refresh_token });
  await check(t, "scope=others ends the other sessions", Boolean(bAfterOthers.error));
  const cAfterOthers = await client().auth.refreshSession({ refresh_token: sessionC.refresh_token });
  await check(t, "scope=others keeps the caller signed in", !cAfterOthers.error, cAfterOthers.error?.message);

  const liveC = cAfterOthers.data.session!;
  const sessionD = await freshSession();
  const globalOut = await fetch(`${BASE_URL}/auth/v1/logout?scope=global`, {
    method: "POST",
    headers: { apikey: ANON, authorization: `Bearer ${liveC.access_token}` },
  });
  await check(t, "scope=global returns 204", globalOut.status === 204, `status=${globalOut.status}`);

  const cAfterGlobal = await client().auth.refreshSession({ refresh_token: liveC.refresh_token });
  const dAfterGlobal = await client().auth.refreshSession({ refresh_token: sessionD.refresh_token });
  await check(t, "scope=global ends every session",
    Boolean(cAfterGlobal.error) && Boolean(dAfterGlobal.error),
    JSON.stringify({ c: cAfterGlobal.error?.message, d: dAfterGlobal.error?.message }));
});
