/**
 * End-to-end check against a running `wrangler dev`, driven by the real
 * @supabase/supabase-js client. The point is wire compatibility, so nothing
 * here may reach into the server's internals.
 *
 * Usage: node test/e2e.mjs
 */
import { createClient } from "@supabase/supabase-js";

const URL = process.env.FLARES_URL ?? "http://localhost:8787";
const ANON = process.env.FLARES_ANON_KEY ?? "local-anon-key";

const supabase = createClient(URL, ANON, {
  auth: { persistSession: false, autoRefreshToken: false, detectSessionInUrl: false },
});

let failures = 0;
function check(name, ok, detail) {
  const status = ok ? "PASS" : "FAIL";
  if (!ok) failures++;
  console.log(`${status}  ${name}${detail && !ok ? `\n      ${detail}` : ""}`);
}

const email = `user-${crypto.randomUUID()}@example.com`;
const password = "correct-horse-battery";

// --- sign up -----------------------------------------------------------
const signUp = await supabase.auth.signUp({
  email,
  password,
  options: { data: { display_name: "Ada" } },
});
check("signUp returns no error", !signUp.error, signUp.error?.message);
check("signUp returns a session", Boolean(signUp.data?.session), JSON.stringify(signUp.data));
check("signUp user carries user_metadata", signUp.data?.user?.user_metadata?.display_name === "Ada",
  JSON.stringify(signUp.data?.user?.user_metadata));
check("signUp user is not anonymous", signUp.data?.user?.is_anonymous === false);
check("signUp app_metadata records provider",
  signUp.data?.user?.app_metadata?.provider === "email",
  JSON.stringify(signUp.data?.user?.app_metadata));

const firstSession = signUp.data?.session;

// --- duplicate signup --------------------------------------------------
const dup = await supabase.auth.signUp({ email, password });
check("duplicate signUp is rejected", Boolean(dup.error), JSON.stringify(dup.data));

// --- password grant ----------------------------------------------------
const signIn = await supabase.auth.signInWithPassword({ email, password });
check("signInWithPassword succeeds", !signIn.error, signIn.error?.message);
check("signIn returns access + refresh token",
  Boolean(signIn.data?.session?.access_token && signIn.data?.session?.refresh_token));
check("session expires_in is 3600", signIn.data?.session?.expires_in === 3600,
  String(signIn.data?.session?.expires_in));

const badPassword = await supabase.auth.signInWithPassword({ email, password: "wrong-password" });
check("wrong password is rejected", Boolean(badPassword.error), JSON.stringify(badPassword.data));

// --- access token shape ------------------------------------------------
const session = signIn.data.session;
const [rawHeader, rawPayload] = session.access_token.split(".");
const header = JSON.parse(atob(rawHeader.replace(/-/g, "+").replace(/_/g, "/")));
const claims = JSON.parse(atob(rawPayload.replace(/-/g, "+").replace(/_/g, "/")));
check("access token is signed with ES256", header.alg === "ES256", JSON.stringify(header));
check("access token header carries kid", Boolean(header.kid), JSON.stringify(header));
check("claims carry GoTrue fields",
  claims.sub && claims.role === "authenticated" && claims.aud === "authenticated" &&
    claims.session_id && claims.is_anonymous === false && claims.email === email,
  JSON.stringify(claims));

// --- local JWKS verification (the reason for ES256) --------------------
const claimsResult = await supabase.auth.getClaims(session.access_token);
check("getClaims verifies against JWKS", !claimsResult.error, claimsResult.error?.message);

// --- authenticated read ------------------------------------------------
const scoped = createClient(URL, ANON, {
  auth: { persistSession: false, autoRefreshToken: false, detectSessionInUrl: false },
  global: { headers: { Authorization: `Bearer ${session.access_token}` } },
});
const gotUser = await scoped.auth.getUser(session.access_token);
check("getUser returns the caller", gotUser.data?.user?.email === email, gotUser.error?.message);

const noToken = await supabase.auth.getUser("not-a-jwt");
check("getUser rejects a bogus token", Boolean(noToken.error), JSON.stringify(noToken.data));

// --- refresh rotation --------------------------------------------------
const refreshed = await supabase.auth.refreshSession({ refresh_token: session.refresh_token });
check("refreshSession succeeds", !refreshed.error, refreshed.error?.message);
check("refresh returns a rotated refresh token",
  refreshed.data?.session?.refresh_token && refreshed.data.session.refresh_token !== session.refresh_token);

const replay = await supabase.auth.refreshSession({ refresh_token: session.refresh_token });
check("replaying a used refresh token is rejected", Boolean(replay.error), JSON.stringify(replay.data));

const afterReplay = await supabase.auth.refreshSession({
  refresh_token: refreshed.data.session.refresh_token,
});
check("token reuse kills the whole rotation family", Boolean(afterReplay.error),
  JSON.stringify(afterReplay.data));

// --- update user -------------------------------------------------------
const stillValid = await supabase.auth.refreshSession({ refresh_token: firstSession.refresh_token });
check("an unrelated session survives the revocation", !stillValid.error, stillValid.error?.message);

const live = stillValid.data.session;
const liveClient = createClient(URL, ANON, {
  auth: { persistSession: false, autoRefreshToken: false, detectSessionInUrl: false },
});
await liveClient.auth.setSession({
  access_token: live.access_token,
  refresh_token: live.refresh_token,
});
const updated = await liveClient.auth.updateUser({ data: { display_name: "Grace" } });
check("updateUser merges user_metadata",
  updated.data?.user?.user_metadata?.display_name === "Grace",
  updated.error?.message ?? JSON.stringify(updated.data?.user?.user_metadata));

// --- sign out ----------------------------------------------------------
const signedOut = await liveClient.auth.signOut();
check("signOut succeeds", !signedOut.error, signedOut.error?.message);

const afterSignOut = await supabase.auth.refreshSession({ refresh_token: live.refresh_token });
check("refresh token is dead after signOut", Boolean(afterSignOut.error),
  JSON.stringify(afterSignOut.data));

console.log(failures === 0 ? "\nall checks passed" : `\n${failures} check(s) failed`);
process.exit(failures === 0 ? 0 : 1);
