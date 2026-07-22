/**
 * End-to-end check against a running `wrangler dev`, driven by the real
 * @supabase/supabase-js client. The point is wire compatibility, so nothing
 * here may reach into the server's internals.
 *
 * Usage: node test/e2e.mjs
 */
import { createClient } from "@supabase/supabase-js";

const BASE_URL = process.env.FLARES_URL ?? "http://localhost:8787";
const ANON = process.env.FLARES_ANON_KEY ?? "local-anon-key";

/**
 * Email sends are rate limited per client IP. Without a distinct address per
 * run the suite would poison itself: one run's sends would exhaust the next
 * run's budget. `wrangler dev` sets no cf-connecting-ip, so the header is
 * supplied here and every request in a run shares one synthetic address.
 */
const RUN_IP = `10.${Math.floor(Math.random() * 256)}.${Math.floor(Math.random() * 256)}.${Math.floor(Math.random() * 256)}`;
const RUN_HEADERS = { "cf-connecting-ip": RUN_IP };
/** The flood test deliberately exhausts a bucket, so it gets its own address. */
const FLOOD_HEADERS = { "cf-connecting-ip": `10.255.${Math.floor(Math.random() * 256)}.${Math.floor(Math.random() * 256)}` };

function client(extraHeaders = {}) {
  return createClient(BASE_URL, ANON, {
    auth: { persistSession: false, autoRefreshToken: false, detectSessionInUrl: false },
    global: { headers: { ...RUN_HEADERS, ...extraHeaders } },
  });
}

const supabase = client();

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
const scoped = client({ Authorization: `Bearer ${session.access_token}` });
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
const liveClient = client();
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
const anonClient = client();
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
const otpClient = client();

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
  check("tokens are returned in the BASE_URL fragment",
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
const noKey = await fetch(`${BASE_URL}/auth/v1/settings`);
check("a request without an apikey is rejected", noKey.status === 401, `status=${noKey.status}`);

const badKey = await fetch(`${BASE_URL}/auth/v1/settings`, { headers: { apikey: "nope" } });
check("a wrong apikey is rejected", badKey.status === 401, `status=${badKey.status}`);

const goodKey = await fetch(`${BASE_URL}/auth/v1/settings`, { headers: { apikey: ANON } });
check("the anon key is accepted", goodKey.status === 200, `status=${goodKey.status}`);

const jwksPublic = await fetch(`${BASE_URL}/auth/v1/.well-known/jwks.json`);
check("JWKS stays publicly readable", jwksPublic.status === 200, `status=${jwksPublic.status}`);

const verifyPublic = await fetch(`${BASE_URL}/auth/v1/verify?token=bogus&type=magiclink`, {
  redirect: "manual",
});
check("emailed links work without an apikey", verifyPublic.status === 302,
  `status=${verifyPublic.status}`);

// --- password change ---------------------------------------------------
const pwEmail = `pw-${crypto.randomUUID()}@example.com`;
const pwClient = client();
const pwSignUp = await pwClient.auth.signUp({ email: pwEmail, password: "first-password-here" });
await pwClient.auth.setSession({
  access_token: pwSignUp.data.session.access_token,
  refresh_token: pwSignUp.data.session.refresh_token,
});

const shortPw = await pwClient.auth.updateUser({ password: "abc" });
check("a too-short password is rejected", Boolean(shortPw.error), JSON.stringify(shortPw.data));

const changed = await pwClient.auth.updateUser({ password: "second-password-here" });
check("updateUser changes the password", !changed.error, changed.error?.message);

const oldPw = await client()
  .auth.signInWithPassword({ email: pwEmail, password: "first-password-here" });
check("the old password stops working", Boolean(oldPw.error), JSON.stringify(oldPw.data));

const newPw = await client()
  .auth.signInWithPassword({ email: pwEmail, password: "second-password-here" });
check("the new password works", !newPw.error, newPw.error?.message);

// --- reauthentication (secure password change) ---------------------------
// The dev config enables SECURITY_UPDATE_PASSWORD_REQUIRE_REAUTHENTICATION.
// A session signed in within 24h is exempt from the nonce (GoTrue's rule),
// which is why the password changes above succeeded without one — a session
// old enough to hit the nonce requirement cannot be aged from out here. What
// is checked is the full flow an app would drive: request a nonce, read it
// from the inbox, present it alongside the new password.
const reauth = await pwClient.auth.reauthenticate();
check("reauthenticate sends a nonce", !reauth.error, reauth.error?.message);

await new Promise((r) => setTimeout(r, 400));
const nonce = latestCodeFor(pwEmail);
check("a reauthentication code was emailed", Boolean(nonce), `log=${LOG}`);

const reauthBlock = (() => {
  try {
    return readFileSync(LOG, "utf8")
      .split("[mailer:console]")
      .filter((b) => b.includes(`to=${pwEmail}`))
      .at(-1) ?? "";
  } catch {
    return "";
  }
})();
check("the reauthentication email is labelled as such",
  reauthBlock.includes("Confirm reauthentication"), reauthBlock.slice(0, 120));
check("the reauthentication email carries no verify link",
  !reauthBlock.includes("/verify?"), reauthBlock.slice(0, 200));

if (nonce) {
  const withNonce = await pwClient.auth.updateUser({
    password: "third-password-here",
    nonce,
  });
  check("updateUser accepts password + nonce", !withNonce.error, withNonce.error?.message);

  const thirdPw = await client()
    .auth.signInWithPassword({ email: pwEmail, password: "third-password-here" });
  check("the nonce-accompanied password change works end to end",
    !thirdPw.error, thirdPw.error?.message);
}

const noSessionReauth = await fetch(`${BASE_URL}/auth/v1/reauthenticate`, {
  headers: { apikey: ANON },
});
check("reauthenticate requires a session", noSessionReauth.status === 401,
  `status=${noSessionReauth.status}`);

// The nonce requirement proper: an access token stays valid for JWT_EXP after
// its session is revoked, and a revoked session is GoTrue's "has not signed
// in recently" case — so signing out (while keeping the JWT) forces the
// nonce path without having to age a session by 24 hours.
const staleEmail = `stale-${crypto.randomUUID()}@example.com`;
const staleClient = client();
const staleSignUp = await staleClient.auth.signUp({
  email: staleEmail,
  password: "stale-first-password",
});
const staleToken = staleSignUp.data.session.access_token;

await staleClient.auth.setSession({
  access_token: staleToken,
  refresh_token: staleSignUp.data.session.refresh_token,
});
await staleClient.auth.reauthenticate();
await new Promise((r) => setTimeout(r, 400));
const staleNonce = latestCodeFor(staleEmail);
check("a nonce arrives before the session ends", Boolean(staleNonce), `log=${LOG}`);

await fetch(`${BASE_URL}/auth/v1/logout?scope=global`, {
  method: "POST",
  headers: { apikey: ANON, authorization: `Bearer ${staleToken}` },
});

const needsNonce = await fetch(`${BASE_URL}/auth/v1/user`, {
  method: "PUT",
  headers: {
    apikey: ANON,
    authorization: `Bearer ${staleToken}`,
    "content-type": "application/json",
  },
  body: JSON.stringify({ password: "stale-second-password" }),
});
const needsNonceBody = await needsNonce.json();
check("a password change without a recent sign-in demands a nonce",
  needsNonce.status === 400 && needsNonceBody.error_code === "reauthentication_needed",
  JSON.stringify(needsNonceBody));

const wrongNonce = await fetch(`${BASE_URL}/auth/v1/user`, {
  method: "PUT",
  headers: {
    apikey: ANON,
    authorization: `Bearer ${staleToken}`,
    "content-type": "application/json",
  },
  body: JSON.stringify({
    password: "stale-second-password",
    nonce: staleNonce === "000000" ? "000001" : "000000",
  }),
});
const wrongNonceBody = await wrongNonce.json();
check("a wrong nonce is rejected",
  wrongNonce.status === 422 && wrongNonceBody.error_code === "reauthentication_not_valid",
  JSON.stringify(wrongNonceBody));

if (staleNonce) {
  const rightNonce = await fetch(`${BASE_URL}/auth/v1/user`, {
    method: "PUT",
    headers: {
      apikey: ANON,
      authorization: `Bearer ${staleToken}`,
      "content-type": "application/json",
    },
    body: JSON.stringify({ password: "stale-second-password", nonce: staleNonce }),
  });
  check("the emailed nonce authorises the change", rightNonce.status === 200,
    `status=${rightNonce.status} ${JSON.stringify(await rightNonce.json().catch(() => null))}`);

  const staleNewPw = await client()
    .auth.signInWithPassword({ email: staleEmail, password: "stale-second-password" });
  check("the nonce-authorised password works", !staleNewPw.error, staleNewPw.error?.message);

  const replayNonce = await fetch(`${BASE_URL}/auth/v1/user`, {
    method: "PUT",
    headers: {
      apikey: ANON,
      authorization: `Bearer ${staleToken}`,
      "content-type": "application/json",
    },
    body: JSON.stringify({ password: "stale-third-password", nonce: staleNonce }),
  });
  check("a spent nonce cannot be reused", replayNonce.status === 422,
    `status=${replayNonce.status}`);
}

// A user with neither a real email nor a phone has nowhere to send a nonce.
const anonReauthClient = client();
const anonReauth = await anonReauthClient.auth.signInAnonymously();
const anonReauthRes = await fetch(`${BASE_URL}/auth/v1/reauthenticate`, {
  headers: {
    apikey: ANON,
    authorization: `Bearer ${anonReauth.data.session.access_token}`,
  },
});
check("reauthenticate refuses a user with no email or phone",
  anonReauthRes.status === 400, `status=${anonReauthRes.status}`);

// --- recovery, end to end ----------------------------------------------
const recoverEmail = `recover-${crypto.randomUUID()}@example.com`;
const recoverClient = client();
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

  const afterReset = await client()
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

  const usesIt = await client()
    .auth.signInWithPassword({ email: magicOnly, password: "chosen-later-password" });
  check("that password then works", !usesIt.error, usesIt.error?.message);
}

// --- email change ------------------------------------------------------
const changeFrom = `from-${crypto.randomUUID()}@example.com`;
const changeTo = `to-${crypto.randomUUID()}@example.com`;
const changeClient = client();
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

  const oldAddress = await client()
    .auth.signInWithPassword({ email: changeFrom, password: "some-password-here" });
  check("the old address no longer signs in", Boolean(oldAddress.error),
    JSON.stringify(oldAddress.data));
}

// --- rate limiting -----------------------------------------------------
const floodTarget = `flood-${crypto.randomUUID()}@example.com`;
let limited = false;
for (let i = 0; i < 34; i++) {
  const res = await fetch(`${BASE_URL}/auth/v1/otp`, {
    method: "POST",
    headers: { apikey: ANON, "content-type": "application/json", ...FLOOD_HEADERS },
    body: JSON.stringify({ email: floodTarget }),
  });
  if (res.status === 429) {
    limited = true;
    break;
  }
}
check("repeated email requests are rate limited", limited);

// --- OAuth ------------------------------------------------------------
// The provider round trip itself cannot run here: it needs real credentials
// and a real consent screen. What is checked is everything on this side of
// the redirect.
const settings = await (await fetch(`${BASE_URL}/auth/v1/settings`, { headers: { apikey: ANON } })).json();
check("configured providers are advertised",
  settings.external?.google === true && settings.external?.github === true,
  JSON.stringify(settings.external));

const authorize = await fetch(
  `${BASE_URL}/auth/v1/authorize?provider=google&redirect_to=${encodeURIComponent("http://localhost:3000/done")}`,
  { headers: { apikey: ANON }, redirect: "manual" },
);
check("/authorize redirects to the provider", authorize.status === 302,
  `status=${authorize.status}`);

const providerUrl = new URL(authorize.headers.get("location") ?? "http://invalid.test");
check("the redirect targets Google", providerUrl.hostname === "accounts.google.com",
  providerUrl.toString());
// CI may run this against a Worker configured with a real Google client id,
// so the expected value comes from the environment when one is supplied.
const expectedGoogleClientId = process.env.GOOGLE_CLIENT_ID ?? "test-google-client-id";
check("the provider request carries our client id",
  providerUrl.searchParams.get("client_id") === expectedGoogleClientId,
  providerUrl.searchParams.get("client_id") ?? "");
check("the provider redirect_uri points back at this Worker",
  providerUrl.searchParams.get("redirect_uri") === `${BASE_URL}/auth/v1/callback/google`,
  providerUrl.searchParams.get("redirect_uri") ?? "");
check("the provider request carries state", Boolean(providerUrl.searchParams.get("state")));

const unknownProvider = await fetch(`${BASE_URL}/auth/v1/authorize?provider=facebook`, {
  headers: { apikey: ANON },
  redirect: "manual",
});
check("an unsupported provider is rejected", unknownProvider.status === 400,
  `status=${unknownProvider.status}`);

// --- native sign-in (grant_type=id_token) -------------------------------
// A real Google ID token cannot be minted from here, so the success path
// stays a third-party exclusion, like the OAuth code exchange above. What is
// checked is everything on this side: parameter validation, the rejection of
// a forged token, and the OAuth error envelope.
const badIdToken = await supabase.auth.signInWithIdToken({
  provider: "google",
  token: "not-a-real-id-token",
});
check("a forged ID token is rejected", Boolean(badIdToken.error),
  JSON.stringify(badIdToken.data));

const rawBadIdToken = await fetch(`${BASE_URL}/auth/v1/token?grant_type=id_token`, {
  method: "POST",
  headers: { apikey: ANON, "content-type": "application/json" },
  body: JSON.stringify({ provider: "google", id_token: "not-a-real-id-token" }),
});
check("a forged ID token answers 400", rawBadIdToken.status === 400,
  `status=${rawBadIdToken.status}`);
const rawBadIdTokenBody = await rawBadIdToken.json();
check("id_token failures say Bad ID token in the OAuth envelope",
  rawBadIdTokenBody.error_description === "Bad ID token",
  JSON.stringify(rawBadIdTokenBody));

const missingIdToken = await fetch(`${BASE_URL}/auth/v1/token?grant_type=id_token`, {
  method: "POST",
  headers: { apikey: ANON, "content-type": "application/json" },
  body: JSON.stringify({ provider: "google" }),
});
const missingIdTokenBody = await missingIdToken.json();
check("a missing id_token is called out",
  missingIdToken.status === 400 && missingIdTokenBody.error_description === "id_token required",
  JSON.stringify(missingIdTokenBody));

const missingProvider = await fetch(`${BASE_URL}/auth/v1/token?grant_type=id_token`, {
  method: "POST",
  headers: { apikey: ANON, "content-type": "application/json" },
  body: JSON.stringify({ id_token: "whatever" }),
});
const missingProviderBody = await missingProvider.json();
check("a missing provider is called out",
  missingProvider.status === 400 &&
    missingProviderBody.error_description === "provider or client_id and issuer required",
  JSON.stringify(missingProviderBody));

// GitHub issues no ID tokens; the grant must refuse it like GoTrue does.
const githubIdToken = await fetch(`${BASE_URL}/auth/v1/token?grant_type=id_token`, {
  method: "POST",
  headers: { apikey: ANON, "content-type": "application/json" },
  body: JSON.stringify({ provider: "github", id_token: "whatever" }),
});
check("a provider without ID tokens is refused", githubIdToken.status === 400,
  `status=${githubIdToken.status}`);

const unknownIdTokenProvider = await fetch(`${BASE_URL}/auth/v1/token?grant_type=id_token`, {
  method: "POST",
  headers: { apikey: ANON, "content-type": "application/json" },
  body: JSON.stringify({ provider: "facebook", id_token: "whatever" }),
});
check("an unconfigured id_token provider is refused", unknownIdTokenProvider.status === 400,
  `status=${unknownIdTokenProvider.status}`);

// --- redirect_to must not be attacker-controlled -----------------------
const evil = "https://attacker.test/steal";
const evilVerify = await fetch(
  `${BASE_URL}/auth/v1/verify?token=bogus&type=magiclink&redirect_to=${encodeURIComponent(evil)}`,
  { redirect: "manual" },
);
const evilTarget = evilVerify.headers.get("location") ?? "";
check("an unlisted redirect_to is replaced, not honoured",
  !evilTarget.startsWith("https://attacker.test"), evilTarget);

const lookalike = "http://localhost:3000.attacker.test/steal";
const lookalikeVerify = await fetch(
  `${BASE_URL}/auth/v1/verify?token=bogus&type=magiclink&redirect_to=${encodeURIComponent(lookalike)}`,
  { redirect: "manual" },
);
check("a look-alike origin is not accepted as a prefix match",
  !(lookalikeVerify.headers.get("location") ?? "").startsWith("http://localhost:3000.attacker.test"),
  lookalikeVerify.headers.get("location") ?? "");

const allowedVerify = await fetch(
  `${BASE_URL}/auth/v1/verify?token=bogus&type=magiclink&redirect_to=${encodeURIComponent("http://localhost:3000/ok")}`,
  { redirect: "manual" },
);
check("an allowed redirect_to is honoured",
  (allowedVerify.headers.get("location") ?? "").startsWith("http://localhost:3000/ok"),
  allowedVerify.headers.get("location") ?? "");

// --- PKCE exchange -----------------------------------------------------
const badCode = await fetch(`${BASE_URL}/auth/v1/token?grant_type=pkce`, {
  method: "POST",
  headers: { apikey: ANON, "content-type": "application/json" },
  body: JSON.stringify({ auth_code: "nonexistent", code_verifier: "whatever" }),
});
check("an unknown auth_code is rejected", badCode.status === 400, `status=${badCode.status}`);
const badCodeBody = await badCode.json();
check("PKCE errors use the OAuth envelope", badCodeBody.error === "invalid_grant",
  JSON.stringify(badCodeBody));

const noGrant = await fetch(`${BASE_URL}/auth/v1/token?grant_type=wat`, {
  method: "POST",
  headers: { apikey: ANON, "content-type": "application/json" },
  body: JSON.stringify({}),
});
check("an unknown grant_type is rejected", noGrant.status === 400, `status=${noGrant.status}`);

// --- identities --------------------------------------------------------
const idEmail = `ident-${crypto.randomUUID()}@example.com`;
const idClient = client();
const idSignUp = await idClient.auth.signUp({ email: idEmail, password: "identity-password" });
await idClient.auth.setSession({
  access_token: idSignUp.data.session.access_token,
  refresh_token: idSignUp.data.session.refresh_token,
});

const withIdentities = await idClient.auth.getUser(idSignUp.data.session.access_token);
const identities = withIdentities.data?.user?.identities ?? [];
check("a password user reports one identity", identities.length === 1,
  JSON.stringify(identities));
check("the credential identity is reported as email", identities[0]?.provider === "email",
  identities[0]?.provider);
check("the identity carries its own id and user_id",
  Boolean(identities[0]?.identity_id && identities[0]?.user_id === withIdentities.data.user.id),
  JSON.stringify(identities[0]));

const unlinkLast = await fetch(
  `${BASE_URL}/auth/v1/user/identities/${identities[0]?.identity_id}`,
  {
    method: "DELETE",
    headers: { apikey: ANON, authorization: `Bearer ${idSignUp.data.session.access_token}` },
  },
);
check("unlinking the only identity is refused", unlinkLast.status === 422,
  `status=${unlinkLast.status}`);

const unlinkMissing = await fetch(`${BASE_URL}/auth/v1/user/identities/does-not-exist`, {
  method: "DELETE",
  headers: { apikey: ANON, authorization: `Bearer ${idSignUp.data.session.access_token}` },
});
check("unlinking an unknown identity is a 404", unlinkMissing.status === 404,
  `status=${unlinkMissing.status}`);

const linkUnknownProvider = await fetch(
  `${BASE_URL}/auth/v1/user/identities/authorize?provider=facebook`,
  {
    headers: { apikey: ANON, authorization: `Bearer ${idSignUp.data.session.access_token}` },
    redirect: "manual",
  },
);
check("linking an unsupported provider is rejected", linkUnknownProvider.status === 400,
  `status=${linkUnknownProvider.status}`);

const linkGoogle = await fetch(
  `${BASE_URL}/auth/v1/user/identities/authorize?provider=google`,
  {
    headers: { apikey: ANON, authorization: `Bearer ${idSignUp.data.session.access_token}` },
    redirect: "manual",
  },
);
check("linking redirects to the provider", linkGoogle.status === 302,
  `status=${linkGoogle.status}`);
check("the link redirect targets Google",
  (linkGoogle.headers.get("location") ?? "").startsWith("https://accounts.google.com"),
  linkGoogle.headers.get("location") ?? "");

// --- sign-out scopes ---------------------------------------------------
const scopeEmail = `scope-${crypto.randomUUID()}@example.com`;
const scopePassword = "scope-test-password";
await client().auth.signUp({ email: scopeEmail, password: scopePassword });

async function freshSession() {
  const res = await client().auth.signInWithPassword({
    email: scopeEmail,
    password: scopePassword,
  });
  return res.data.session;
}

const sessionA = await freshSession();
const sessionB = await freshSession();

const localOut = await fetch(`${BASE_URL}/auth/v1/logout?scope=local`, {
  method: "POST",
  headers: { apikey: ANON, authorization: `Bearer ${sessionA.access_token}` },
});
check("scope=local returns 204", localOut.status === 204, `status=${localOut.status}`);

const aAfterLocal = await client().auth.refreshSession({ refresh_token: sessionA.refresh_token });
check("scope=local ends its own session", Boolean(aAfterLocal.error));
const bAfterLocal = await client().auth.refreshSession({ refresh_token: sessionB.refresh_token });
check("scope=local leaves other sessions alone", !bAfterLocal.error, bAfterLocal.error?.message);

const sessionC = await freshSession();
const liveB = bAfterLocal.data.session;

const othersOut = await fetch(`${BASE_URL}/auth/v1/logout?scope=others`, {
  method: "POST",
  headers: { apikey: ANON, authorization: `Bearer ${sessionC.access_token}` },
});
check("scope=others returns 204", othersOut.status === 204, `status=${othersOut.status}`);

const bAfterOthers = await client().auth.refreshSession({ refresh_token: liveB.refresh_token });
check("scope=others ends the other sessions", Boolean(bAfterOthers.error));
const cAfterOthers = await client().auth.refreshSession({ refresh_token: sessionC.refresh_token });
check("scope=others keeps the caller signed in", !cAfterOthers.error, cAfterOthers.error?.message);

const liveC = cAfterOthers.data.session;
const sessionD = await freshSession();
const globalOut = await fetch(`${BASE_URL}/auth/v1/logout?scope=global`, {
  method: "POST",
  headers: { apikey: ANON, authorization: `Bearer ${liveC.access_token}` },
});
check("scope=global returns 204", globalOut.status === 204, `status=${globalOut.status}`);

const cAfterGlobal = await client().auth.refreshSession({ refresh_token: liveC.refresh_token });
const dAfterGlobal = await client().auth.refreshSession({ refresh_token: sessionD.refresh_token });
check("scope=global ends every session",
  Boolean(cAfterGlobal.error) && Boolean(dAfterGlobal.error),
  JSON.stringify({ c: cAfterGlobal.error?.message, d: dAfterGlobal.error?.message }));

// --- phone ------------------------------------------------------------
function latestSmsFor(number) {
  let log;
  try {
    log = readFileSync(LOG, "utf8");
  } catch {
    return null;
  }
  const blocks = log.split("[sms:console]").filter((b) => b.includes(`to=${number}`));
  return blocks.at(-1)?.match(/\b(\d{6})\b/)?.[1] ?? null;
}

const phoneNumber = `+1555${String(Math.floor(Math.random() * 10_000_000)).padStart(7, "0")}`;
const phonePassword = "phone-account-password";
const phoneClient = client();

const phoneSignUp = await phoneClient.auth.signUp({
  phone: phoneNumber,
  password: phonePassword,
});
check("phone signUp succeeds", !phoneSignUp.error, phoneSignUp.error?.message);
check("phone signUp returns no session yet", !phoneSignUp.data?.session,
  JSON.stringify(phoneSignUp.data?.session));
check("the user reports its phone number", phoneSignUp.data?.user?.phone === phoneNumber,
  phoneSignUp.data?.user?.phone);
check("a phone-only user reports no email", phoneSignUp.data?.user?.email === "",
  JSON.stringify(phoneSignUp.data?.user?.email));

const beforeConfirm = await client().auth.signInWithPassword({
  phone: phoneNumber,
  password: phonePassword,
});
check("an unconfirmed number cannot sign in", Boolean(beforeConfirm.error),
  JSON.stringify(beforeConfirm.data?.session));

await new Promise((r) => setTimeout(r, 400));
const smsCode = latestSmsFor(phoneNumber);
check("a code was sent by SMS", Boolean(smsCode), `log=${LOG}`);

if (smsCode) {
  const wrongSms = await phoneClient.auth.verifyOtp({
    phone: phoneNumber,
    token: smsCode === "000000" ? "000001" : "000000",
    type: "sms",
  });
  check("a wrong SMS code is rejected", Boolean(wrongSms.error), JSON.stringify(wrongSms.data));

  const confirmed = await phoneClient.auth.verifyOtp({
    phone: phoneNumber,
    token: smsCode,
    type: "sms",
  });
  check("verifying the SMS code returns a session", Boolean(confirmed.data?.session),
    confirmed.error?.message);
  check("the number is marked confirmed", Boolean(confirmed.data?.user?.phone_confirmed_at),
    JSON.stringify(confirmed.data?.user?.phone_confirmed_at));

  const afterConfirm = await client().auth.signInWithPassword({
    phone: phoneNumber,
    password: phonePassword,
  });
  check("a confirmed number signs in with a password", !afterConfirm.error,
    afterConfirm.error?.message);
  check("phone sign-in claims are well formed",
    afterConfirm.data?.session?.access_token?.split(".").length === 3);
}

// A second signup on the same number must be refused.
const dupPhone = await client().auth.signUp({ phone: phoneNumber, password: "another-password" });
check("a duplicate phone signup is rejected", Boolean(dupPhone.error),
  JSON.stringify(dupPhone.data));

// Passwordless phone OTP for a known number.
const otpPhoneRes = await phoneClient.auth.signInWithOtp({ phone: phoneNumber });
check("phone OTP request succeeds", !otpPhoneRes.error, otpPhoneRes.error?.message);
await new Promise((r) => setTimeout(r, 400));
const secondSms = latestSmsFor(phoneNumber);
check("a fresh SMS code arrives", Boolean(secondSms) && secondSms !== smsCode,
  `${smsCode} -> ${secondSms}`);

if (secondSms) {
  const smsSignIn = await phoneClient.auth.verifyOtp({
    phone: phoneNumber,
    token: secondSms,
    type: "sms",
  });
  check("phone OTP sign-in returns a session", Boolean(smsSignIn.data?.session),
    smsSignIn.error?.message);

  // Reauthentication for a phone-only account goes out by SMS.
  const phoneReauth = await fetch(`${BASE_URL}/auth/v1/reauthenticate`, {
    headers: {
      apikey: ANON,
      authorization: `Bearer ${smsSignIn.data.session.access_token}`,
      ...RUN_HEADERS,
    },
  });
  check("reauthenticate reaches a phone-only user", phoneReauth.status === 200,
    `status=${phoneReauth.status}`);
  const phoneReauthBody = await phoneReauth.json();
  check("phone reauthentication reports a message id",
    Boolean(phoneReauthBody.message_id), JSON.stringify(phoneReauthBody));
  await new Promise((r) => setTimeout(r, 400));
  const phoneNonce = latestSmsFor(phoneNumber);
  check("a reauthentication code arrives by SMS",
    Boolean(phoneNonce) && phoneNonce !== secondSms, `${secondSms} -> ${phoneNonce}`);

  // --- phone change ------------------------------------------------------
  const newNumber = `+1666${String(Math.floor(Math.random() * 10_000_000)).padStart(7, "0")}`;
  await phoneClient.auth.setSession({
    access_token: smsSignIn.data.session.access_token,
    refresh_token: smsSignIn.data.session.refresh_token,
  });
  const phoneChange = await phoneClient.auth.updateUser({ phone: newNumber });
  check("a phone change is accepted", !phoneChange.error, phoneChange.error?.message);
  check("the number does not switch before confirmation",
    phoneChange.data?.user?.phone === phoneNumber, phoneChange.data?.user?.phone);

  await new Promise((r) => setTimeout(r, 400));
  const changeSms = latestSmsFor(newNumber);
  check("the confirmation goes to the new number", Boolean(changeSms), `log=${LOG}`);

  if (changeSms) {
    const confirmedChange = await phoneClient.auth.verifyOtp({
      phone: newNumber,
      token: changeSms,
      type: "phone_change",
    });
    check("confirming applies the new number",
      confirmedChange.data?.user?.phone === newNumber,
      confirmedChange.error?.message ?? confirmedChange.data?.user?.phone);
  }
}

const badNumber = await client().auth.signUp({ phone: "12", password: "short-number" });
check("a malformed phone number is rejected", Boolean(badNumber.error),
  JSON.stringify(badNumber.data));

const phoneSettings = await (
  await fetch(`${BASE_URL}/auth/v1/settings`, { headers: { apikey: ANON } })
).json();
check("settings advertise phone support", phoneSettings.external?.phone === true,
  JSON.stringify(phoneSettings.external?.phone));

// --- MFA (TOTP) --------------------------------------------------------
// Codes are computed here with an independent implementation, so a bug that
// affected both sign and verify would not cancel itself out.
const { createHmac } = await import("node:crypto");

function totpNow(secretBase32, at = Date.now()) {
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  let bits = 0;
  let value = 0;
  const bytes = [];
  for (const char of secretBase32.toUpperCase().replace(/=+$/, "")) {
    value = (value << 5) | alphabet.indexOf(char);
    bits += 5;
    if (bits >= 8) {
      bytes.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }

  const counter = Math.floor(at / 1000 / 30);
  const buf = Buffer.alloc(8);
  buf.writeUInt32BE(Math.floor(counter / 2 ** 32), 0);
  buf.writeUInt32BE(counter >>> 0, 4);

  const mac = createHmac("sha1", Buffer.from(bytes)).update(buf).digest();
  const offset = mac[mac.length - 1] & 0x0f;
  const binary =
    ((mac[offset] & 0x7f) << 24) |
    ((mac[offset + 1] & 0xff) << 16) |
    ((mac[offset + 2] & 0xff) << 8) |
    (mac[offset + 3] & 0xff);
  return String(binary % 1_000_000).padStart(6, "0");
}

const mfaEmail = `mfa-${crypto.randomUUID()}@example.com`;
const mfaClient = client();
const mfaSignUp = await mfaClient.auth.signUp({ email: mfaEmail, password: "mfa-account-pass" });
await mfaClient.auth.setSession({
  access_token: mfaSignUp.data.session.access_token,
  refresh_token: mfaSignUp.data.session.refresh_token,
});

function claimsOf(token) {
  return JSON.parse(atob(token.split(".")[1].replace(/-/g, "+").replace(/_/g, "/")));
}

check("a fresh session is aal1", claimsOf(mfaSignUp.data.session.access_token).aal === "aal1",
  claimsOf(mfaSignUp.data.session.access_token).aal);

const enrolled = await mfaClient.auth.mfa.enroll({
  factorType: "totp",
  friendlyName: "my-phone",
});
check("enrolling a TOTP factor succeeds", !enrolled.error, enrolled.error?.message);
check("enrolment returns a secret", Boolean(enrolled.data?.totp?.secret));
check("enrolment returns an otpauth URI",
  (enrolled.data?.totp?.uri ?? "").startsWith("otpauth://totp/"), enrolled.data?.totp?.uri);

const factorId = enrolled.data?.id;
const secret = enrolled.data?.totp?.secret;

const listed = await mfaClient.auth.mfa.listFactors();
check("the factor is listed as unverified",
  listed.data?.totp?.length === 0 || listed.data?.all?.[0]?.status === "unverified",
  JSON.stringify(listed.data));

const dupName = await mfaClient.auth.mfa.enroll({ factorType: "totp", friendlyName: "my-phone" });
check("a duplicate friendly name is rejected", Boolean(dupName.error), JSON.stringify(dupName.data));

const challenge = await mfaClient.auth.mfa.challenge({ factorId });
check("a challenge can be opened", !challenge.error, challenge.error?.message);

const wrongCode = await mfaClient.auth.mfa.verify({
  factorId,
  challengeId: challenge.data.id,
  code: "000000",
});
check("a wrong TOTP code is rejected", Boolean(wrongCode.error), JSON.stringify(wrongCode.data));

const goodChallenge = await mfaClient.auth.mfa.challenge({ factorId });
const verified = await mfaClient.auth.mfa.verify({
  factorId,
  challengeId: goodChallenge.data.id,
  code: totpNow(secret),
});
check("a correct TOTP code verifies", !verified.error, verified.error?.message);
check("verification returns a new access token", Boolean(verified.data?.access_token));
check("the new token is aal2", claimsOf(verified.data.access_token).aal === "aal2",
  claimsOf(verified.data.access_token).aal);
check("the token records the method used",
  claimsOf(verified.data.access_token).amr?.[0]?.method === "totp",
  JSON.stringify(claimsOf(verified.data.access_token).amr));

const replayChallenge = await mfaClient.auth.mfa.verify({
  factorId,
  challengeId: goodChallenge.data.id,
  code: totpNow(secret),
});
check("a spent challenge cannot be reused", Boolean(replayChallenge.error),
  JSON.stringify(replayChallenge.data));

const afterVerify = await mfaClient.auth.mfa.listFactors();
check("the factor is now verified",
  (afterVerify.data?.totp ?? []).some((f) => f.id === factorId),
  JSON.stringify(afterVerify.data));

// Another user must not be able to touch this factor.
const strangerClient = client();
const stranger = await strangerClient.auth.signUp({
  email: `stranger-${crypto.randomUUID()}@example.com`,
  password: "stranger-password",
});
const stolen = await fetch(`${BASE_URL}/auth/v1/factors/${factorId}/challenge`, {
  method: "POST",
  headers: { apikey: ANON, authorization: `Bearer ${stranger.data.session.access_token}` },
});
check("another user cannot challenge someone else's factor", stolen.status === 404,
  `status=${stolen.status}`);

const unenrolled = await mfaClient.auth.mfa.unenroll({ factorId });
check("a factor can be unenrolled", !unenrolled.error, unenrolled.error?.message);

const afterUnenroll = await mfaClient.auth.mfa.listFactors();
check("the factor is gone after unenrolling",
  !(afterUnenroll.data?.totp ?? []).some((f) => f.id === factorId),
  JSON.stringify(afterUnenroll.data));

console.log(failures === 0 ? "\nall checks passed" : `\n${failures} check(s) failed`);
process.exit(failures === 0 ? 0 : 1);
