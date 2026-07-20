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

// --- anonymous sign-in -------------------------------------------------
const anonClient = createClient(URL, ANON, {
  auth: { persistSession: false, autoRefreshToken: false, detectSessionInUrl: false },
});
const anonIn = await anonClient.auth.signInAnonymously({ options: { data: { seat: "12A" } } });
check("signInAnonymously succeeds", !anonIn.error, anonIn.error?.message);
check("anonymous user is flagged", anonIn.data?.user?.is_anonymous === true,
  JSON.stringify(anonIn.data?.user));
check("anonymous user reports no email", anonIn.data?.user?.email === "",
  JSON.stringify(anonIn.data?.user?.email));
check("anonymous user has no email_confirmed_at",
  anonIn.data?.user?.email_confirmed_at === null,
  JSON.stringify(anonIn.data?.user?.email_confirmed_at));
check("anonymous app_metadata records provider",
  anonIn.data?.user?.app_metadata?.provider === "anonymous",
  JSON.stringify(anonIn.data?.user?.app_metadata));
check("anonymous user keeps user_metadata", anonIn.data?.user?.user_metadata?.seat === "12A",
  JSON.stringify(anonIn.data?.user?.user_metadata));

const anonSession = anonIn.data?.session;
const anonClaims = anonSession
  ? JSON.parse(atob(anonSession.access_token.split(".")[1].replace(/-/g, "+").replace(/_/g, "/")))
  : {};
check("anonymous access token claims is_anonymous", anonClaims.is_anonymous === true,
  JSON.stringify(anonClaims));
check("anonymous user still gets the authenticated role",
  anonClaims.role === "authenticated", JSON.stringify(anonClaims.role));

const anonRefreshed = await anonClient.auth.refreshSession({
  refresh_token: anonSession.refresh_token,
});
check("anonymous session refreshes", !anonRefreshed.error, anonRefreshed.error?.message);

const secondAnon = await anonClient.auth.signInAnonymously();
check("a second anonymous sign-in gets a distinct user",
  secondAnon.data?.user?.id && secondAnon.data.user.id !== anonIn.data?.user?.id,
  secondAnon.error?.message);

// --- magic link / email OTP -------------------------------------------
// The console mailer prints the message to the dev server log; reading the
// code back from there keeps the test on the same path a real inbox would.
const { readFileSync } = await import("node:fs");
const LOG = process.env.FLARES_LOG ?? "/tmp/wd.log";

function latestCodeFor(address) {
  let log;
  try {
    log = readFileSync(LOG, "utf8");
  } catch {
    return null;
  }
  const blocks = log.split("[mailer:console]").filter((b) => b.includes(`to=${address}`));
  const last = blocks.at(-1);
  return last?.match(/\b(\d{6})\b/)?.[1] ?? null;
}

const otpEmail = `otp-${crypto.randomUUID()}@example.com`;
const otpClient = createClient(URL, ANON, {
  auth: { persistSession: false, autoRefreshToken: false, detectSessionInUrl: false },
});

const otpRequest = await otpClient.auth.signInWithOtp({ email: otpEmail });
check("signInWithOtp accepts a new address", !otpRequest.error, otpRequest.error?.message);

await new Promise((r) => setTimeout(r, 400));
const code = latestCodeFor(otpEmail);
check("a six-digit code was emailed", Boolean(code), `log=${LOG}`);

if (code) {
  const wrongCode = await otpClient.auth.verifyOtp({
    email: otpEmail,
    token: code === "000000" ? "000001" : "000000",
    type: "email",
  });
  check("a wrong code is rejected", Boolean(wrongCode.error), JSON.stringify(wrongCode.data));

  const verified = await otpClient.auth.verifyOtp({ email: otpEmail, token: code, type: "email" });
  check("verifyOtp returns a session", Boolean(verified.data?.session), verified.error?.message);
  check("OTP sign-in confirms the email",
    Boolean(verified.data?.user?.email_confirmed_at), JSON.stringify(verified.data?.user));
  check("OTP user carries the right email", verified.data?.user?.email === otpEmail);

  const replayCode = await otpClient.auth.verifyOtp({
    email: otpEmail,
    token: code,
    type: "email",
  });
  check("a spent code cannot be reused", Boolean(replayCode.error), JSON.stringify(replayCode.data));
}

// A second request for a known address must supersede the previous code.
await otpClient.auth.signInWithOtp({ email: otpEmail });
await new Promise((r) => setTimeout(r, 400));
const secondCode = latestCodeFor(otpEmail);
check("a repeat request issues a different code", secondCode && secondCode !== code,
  `${code} -> ${secondCode}`);

// create_user: false must not register an unknown address.
const unknown = `nobody-${crypto.randomUUID()}@example.com`;
const noCreate = await otpClient.auth.signInWithOtp({
  email: unknown,
  options: { shouldCreateUser: false },
});
check("shouldCreateUser:false still answers 200", !noCreate.error, noCreate.error?.message);
check("shouldCreateUser:false sends nothing", latestCodeFor(unknown) === null);

// --- password recovery -------------------------------------------------
const recovery = await otpClient.auth.resetPasswordForEmail(email);
check("resetPasswordForEmail succeeds", !recovery.error, recovery.error?.message);
await new Promise((r) => setTimeout(r, 400));
check("a recovery code was emailed", Boolean(latestCodeFor(email)));

const unknownRecovery = await otpClient.auth.resetPasswordForEmail(
  `ghost-${crypto.randomUUID()}@example.com`,
);
check("recovery does not reveal unknown addresses", !unknownRecovery.error,
  unknownRecovery.error?.message);

// --- emailed link (GET /verify) ---------------------------------------
const linkEmail = `link-${crypto.randomUUID()}@example.com`;
await otpClient.auth.signInWithOtp({ email: linkEmail });
await new Promise((r) => setTimeout(r, 400));
const logText = (() => {
  try {
    return readFileSync(LOG, "utf8");
  } catch {
    return "";
  }
})();
const linkBlock = logText.split("[mailer:console]").filter((b) => b.includes(`to=${linkEmail}`)).at(-1);
const link = linkBlock?.match(/(http:\/\/\S*\/verify\?\S+)/)?.[1];
check("the email contains a verify link", Boolean(link), linkBlock?.slice(0, 200));

if (link) {
  const res = await fetch(link, { redirect: "manual" });
  check("GET /verify redirects", res.status === 302, `status=${res.status}`);
  const location = res.headers.get("location") ?? "";
  const fragment = new URLSearchParams(location.split("#")[1] ?? "");
  check("tokens are returned in the URL fragment",
    Boolean(fragment.get("access_token") && fragment.get("refresh_token")), location);
  check("the fragment declares a bearer token", fragment.get("token_type") === "bearer");

  const replayLink = await fetch(link, { redirect: "manual" });
  const replayFragment = new URLSearchParams(
    (replayLink.headers.get("location") ?? "").split("#")[1] ?? "",
  );
  check("a spent link redirects with an error", Boolean(replayFragment.get("error")),
    replayLink.headers.get("location") ?? "");
}

// --- apikey enforcement ------------------------------------------------
const noKey = await fetch(`${URL}/auth/v1/settings`);
check("a request without an apikey is rejected", noKey.status === 401, `status=${noKey.status}`);

const badKey = await fetch(`${URL}/auth/v1/settings`, { headers: { apikey: "nope" } });
check("a wrong apikey is rejected", badKey.status === 401, `status=${badKey.status}`);

const goodKey = await fetch(`${URL}/auth/v1/settings`, { headers: { apikey: ANON } });
check("the anon key is accepted", goodKey.status === 200, `status=${goodKey.status}`);

const jwksPublic = await fetch(`${URL}/auth/v1/.well-known/jwks.json`);
check("JWKS stays publicly readable", jwksPublic.status === 200, `status=${jwksPublic.status}`);

const verifyPublic = await fetch(`${URL}/auth/v1/verify?token=bogus&type=magiclink`, {
  redirect: "manual",
});
check("emailed links work without an apikey", verifyPublic.status === 302,
  `status=${verifyPublic.status}`);

// --- password change ---------------------------------------------------
const pwEmail = `pw-${crypto.randomUUID()}@example.com`;
const pwClient = createClient(URL, ANON, {
  auth: { persistSession: false, autoRefreshToken: false, detectSessionInUrl: false },
});
const pwSignUp = await pwClient.auth.signUp({ email: pwEmail, password: "first-password-here" });
await pwClient.auth.setSession({
  access_token: pwSignUp.data.session.access_token,
  refresh_token: pwSignUp.data.session.refresh_token,
});

const shortPw = await pwClient.auth.updateUser({ password: "abc" });
check("a too-short password is rejected", Boolean(shortPw.error), JSON.stringify(shortPw.data));

const changed = await pwClient.auth.updateUser({ password: "second-password-here" });
check("updateUser changes the password", !changed.error, changed.error?.message);

const oldPw = await createClient(URL, ANON, { auth: { persistSession: false } })
  .auth.signInWithPassword({ email: pwEmail, password: "first-password-here" });
check("the old password stops working", Boolean(oldPw.error), JSON.stringify(oldPw.data));

const newPw = await createClient(URL, ANON, { auth: { persistSession: false } })
  .auth.signInWithPassword({ email: pwEmail, password: "second-password-here" });
check("the new password works", !newPw.error, newPw.error?.message);

// --- recovery, end to end ----------------------------------------------
const recoverEmail = `recover-${crypto.randomUUID()}@example.com`;
const recoverClient = createClient(URL, ANON, {
  auth: { persistSession: false, autoRefreshToken: false, detectSessionInUrl: false },
});
await recoverClient.auth.signUp({ email: recoverEmail, password: "forgotten-password" });
await recoverClient.auth.resetPasswordForEmail(recoverEmail);
await new Promise((r) => setTimeout(r, 400));

const recoverCode = latestCodeFor(recoverEmail);
check("a recovery code arrives", Boolean(recoverCode));

if (recoverCode) {
  const recovered = await recoverClient.auth.verifyOtp({
    email: recoverEmail,
    token: recoverCode,
    type: "recovery",
  });
  check("the recovery code yields a session", Boolean(recovered.data?.session),
    recovered.error?.message);

  await recoverClient.auth.setSession({
    access_token: recovered.data.session.access_token,
    refresh_token: recovered.data.session.refresh_token,
  });
  const reset = await recoverClient.auth.updateUser({ password: "brand-new-password" });
  check("a password can be set from a recovery session", !reset.error, reset.error?.message);

  const afterReset = await createClient(URL, ANON, { auth: { persistSession: false } })
    .auth.signInWithPassword({ email: recoverEmail, password: "brand-new-password" });
  check("recovery completes end to end", !afterReset.error, afterReset.error?.message);
}

// A passwordless user must be able to acquire a password too.
const magicOnly = `magic-${crypto.randomUUID()}@example.com`;
await recoverClient.auth.signInWithOtp({ email: magicOnly });
await new Promise((r) => setTimeout(r, 400));
const magicCode = latestCodeFor(magicOnly);
if (magicCode) {
  const magicSession = await recoverClient.auth.verifyOtp({
    email: magicOnly,
    token: magicCode,
    type: "email",
  });
  await recoverClient.auth.setSession({
    access_token: magicSession.data.session.access_token,
    refresh_token: magicSession.data.session.refresh_token,
  });
  const setPw = await recoverClient.auth.updateUser({ password: "chosen-later-password" });
  check("a passwordless user can set a password", !setPw.error, setPw.error?.message);

  const usesIt = await createClient(URL, ANON, { auth: { persistSession: false } })
    .auth.signInWithPassword({ email: magicOnly, password: "chosen-later-password" });
  check("that password then works", !usesIt.error, usesIt.error?.message);
}

// --- email change ------------------------------------------------------
const changeFrom = `from-${crypto.randomUUID()}@example.com`;
const changeTo = `to-${crypto.randomUUID()}@example.com`;
const changeClient = createClient(URL, ANON, {
  auth: { persistSession: false, autoRefreshToken: false, detectSessionInUrl: false },
});
const changeSignUp = await changeClient.auth.signUp({
  email: changeFrom,
  password: "some-password-here",
});
await changeClient.auth.setSession({
  access_token: changeSignUp.data.session.access_token,
  refresh_token: changeSignUp.data.session.refresh_token,
});

const takenEmail = await changeClient.auth.updateUser({ email: pwEmail });
check("changing to a taken address is rejected", Boolean(takenEmail.error),
  JSON.stringify(takenEmail.data));

const requested = await changeClient.auth.updateUser({ email: changeTo });
check("an email change is accepted", !requested.error, requested.error?.message);
check("the address does not switch before confirmation",
  requested.data?.user?.email === changeFrom, requested.data?.user?.email);

await new Promise((r) => setTimeout(r, 400));
const changeCode = latestCodeFor(changeTo);
check("the confirmation goes to the new address", Boolean(changeCode));

if (changeCode) {
  const confirmed = await changeClient.auth.verifyOtp({
    email: changeTo,
    token: changeCode,
    type: "email_change",
  });
  check("confirming applies the new address", confirmed.data?.user?.email === changeTo,
    confirmed.error?.message ?? confirmed.data?.user?.email);

  const oldAddress = await createClient(URL, ANON, { auth: { persistSession: false } })
    .auth.signInWithPassword({ email: changeFrom, password: "some-password-here" });
  check("the old address no longer signs in", Boolean(oldAddress.error),
    JSON.stringify(oldAddress.data));
}

// --- rate limiting -----------------------------------------------------
const floodTarget = `flood-${crypto.randomUUID()}@example.com`;
let limited = false;
for (let i = 0; i < 34; i++) {
  const res = await fetch(`${URL}/auth/v1/otp`, {
    method: "POST",
    headers: { apikey: ANON, "content-type": "application/json" },
    body: JSON.stringify({ email: floodTarget }),
  });
  if (res.status === 429) {
    limited = true;
    break;
  }
}
check("repeated email requests are rate limited", limited);

console.log(failures === 0 ? "\nall checks passed" : `\n${failures} check(s) failed`);
process.exit(failures === 0 ? 0 : 1);
