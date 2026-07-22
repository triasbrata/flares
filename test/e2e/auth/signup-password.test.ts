/**
 * Sign-up and the password grant: user creation, duplicate rejection,
 * signInWithPassword, access-token shape (ES256 + GoTrue claims), JWKS
 * verification via getClaims, and getUser.
 */
import { test } from "node:test";
import { client, check, claimsOf, headerOf } from "../helpers.ts";

test("signup-password", async (t) => {
  const supabase = client();
  const email = `user-${crypto.randomUUID()}@example.com`;
  const password = "correct-horse-battery";

  // --- sign up -----------------------------------------------------------
  const signUp = await supabase.auth.signUp({
    email,
    password,
    options: { data: { display_name: "Ada" } },
  });
  await check(t, "signUp returns no error", !signUp.error, signUp.error?.message);
  await check(t, "signUp returns a session", Boolean(signUp.data?.session), JSON.stringify(signUp.data));
  await check(t, "signUp user carries user_metadata", signUp.data?.user?.user_metadata?.display_name === "Ada",
    JSON.stringify(signUp.data?.user?.user_metadata));
  await check(t, "signUp user is not anonymous", signUp.data?.user?.is_anonymous === false);
  await check(t, "signUp app_metadata records provider",
    signUp.data?.user?.app_metadata?.provider === "email",
    JSON.stringify(signUp.data?.user?.app_metadata));

  // --- duplicate signup --------------------------------------------------
  const dup = await supabase.auth.signUp({ email, password });
  await check(t, "duplicate signUp is rejected", Boolean(dup.error), JSON.stringify(dup.data));

  // --- password grant ----------------------------------------------------
  const signIn = await supabase.auth.signInWithPassword({ email, password });
  await check(t, "signInWithPassword succeeds", !signIn.error, signIn.error?.message);
  await check(t, "signIn returns access + refresh token",
    Boolean(signIn.data?.session?.access_token && signIn.data?.session?.refresh_token));
  await check(t, "session expires_in is 3600", signIn.data?.session?.expires_in === 3600,
    String(signIn.data?.session?.expires_in));

  const badPassword = await supabase.auth.signInWithPassword({ email, password: "wrong-password" });
  await check(t, "wrong password is rejected", Boolean(badPassword.error), JSON.stringify(badPassword.data));

  // --- access token shape ------------------------------------------------
  const session = signIn.data.session!;
  const header = headerOf(session.access_token);
  const claims = claimsOf(session.access_token);
  await check(t, "access token is signed with ES256", header.alg === "ES256", JSON.stringify(header));
  await check(t, "access token header carries kid", Boolean(header.kid), JSON.stringify(header));
  await check(t, "claims carry GoTrue fields",
    claims.sub && claims.role === "authenticated" && claims.aud === "authenticated" &&
      claims.session_id && claims.is_anonymous === false && claims.email === email,
    JSON.stringify(claims));

  // --- local JWKS verification (the reason for ES256) --------------------
  const claimsResult = await supabase.auth.getClaims(session.access_token);
  await check(t, "getClaims verifies against JWKS", !claimsResult.error, claimsResult.error?.message);

  // --- authenticated read ------------------------------------------------
  const scoped = client({ Authorization: `Bearer ${session.access_token}` });
  const gotUser = await scoped.auth.getUser(session.access_token);
  await check(t, "getUser returns the caller", gotUser.data?.user?.email === email, gotUser.error?.message);

  const noToken = await supabase.auth.getUser("not-a-jwt");
  await check(t, "getUser rejects a bogus token", Boolean(noToken.error), JSON.stringify(noToken.data));
});
