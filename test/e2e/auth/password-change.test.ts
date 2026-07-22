/**
 * Password change and secure-password-change reauthentication. The dev config
 * enables SECURITY_UPDATE_PASSWORD_REQUIRE_REAUTHENTICATION; a session signed
 * in within 24h is exempt from the nonce (GoTrue's rule), which is why the
 * plain changes succeed without one. The nonce requirement proper is forced
 * by revoking the session while keeping the JWT.
 */
import { test } from "node:test";
import {
  client, check, sleep, latestCodeFor, latestMailBlockFor, BASE_URL, ANON, LOG,
} from "../helpers.ts";

test("password-change", async (t) => {
  // --- password change ---------------------------------------------------
  const pwEmail = `pw-${crypto.randomUUID()}@example.com`;
  const pwClient = client();
  const pwSignUp = await pwClient.auth.signUp({ email: pwEmail, password: "first-password-here" });
  await pwClient.auth.setSession({
    access_token: pwSignUp.data.session!.access_token,
    refresh_token: pwSignUp.data.session!.refresh_token,
  });

  const shortPw = await pwClient.auth.updateUser({ password: "abc" });
  await check(t, "a too-short password is rejected", Boolean(shortPw.error), JSON.stringify(shortPw.data));

  const changed = await pwClient.auth.updateUser({ password: "second-password-here" });
  await check(t, "updateUser changes the password", !changed.error, changed.error?.message);

  const oldPw = await client()
    .auth.signInWithPassword({ email: pwEmail, password: "first-password-here" });
  await check(t, "the old password stops working", Boolean(oldPw.error), JSON.stringify(oldPw.data));

  const newPw = await client()
    .auth.signInWithPassword({ email: pwEmail, password: "second-password-here" });
  await check(t, "the new password works", !newPw.error, newPw.error?.message);

  // --- reauthentication (secure password change) -------------------------
  // What is checked is the full flow an app would drive: request a nonce,
  // read it from the inbox, present it alongside the new password.
  const reauth = await pwClient.auth.reauthenticate();
  await check(t, "reauthenticate sends a nonce", !reauth.error, reauth.error?.message);

  await sleep(400);
  const nonce = latestCodeFor(pwEmail);
  await check(t, "a reauthentication code was emailed", Boolean(nonce), `log=${LOG}`);

  const reauthBlock = latestMailBlockFor(pwEmail) ?? "";
  await check(t, "the reauthentication email is labelled as such",
    reauthBlock.includes("Confirm reauthentication"), reauthBlock.slice(0, 120));
  await check(t, "the reauthentication email carries no verify link",
    !reauthBlock.includes("/verify?"), reauthBlock.slice(0, 200));

  if (nonce) {
    const withNonce = await pwClient.auth.updateUser({
      password: "third-password-here",
      nonce,
    });
    await check(t, "updateUser accepts password + nonce", !withNonce.error, withNonce.error?.message);

    const thirdPw = await client()
      .auth.signInWithPassword({ email: pwEmail, password: "third-password-here" });
    await check(t, "the nonce-accompanied password change works end to end",
      !thirdPw.error, thirdPw.error?.message);
  }

  const noSessionReauth = await fetch(`${BASE_URL}/auth/v1/reauthenticate`, {
    headers: { apikey: ANON },
  });
  await check(t, "reauthenticate requires a session", noSessionReauth.status === 401,
    `status=${noSessionReauth.status}`);

  // The nonce requirement proper: an access token stays valid for JWT_EXP
  // after its session is revoked, and a revoked session is GoTrue's "has not
  // signed in recently" case — so signing out (while keeping the JWT) forces
  // the nonce path without having to age a session by 24 hours.
  const staleEmail = `stale-${crypto.randomUUID()}@example.com`;
  const staleClient = client();
  const staleSignUp = await staleClient.auth.signUp({
    email: staleEmail,
    password: "stale-first-password",
  });
  const staleToken = staleSignUp.data.session!.access_token;

  await staleClient.auth.setSession({
    access_token: staleToken,
    refresh_token: staleSignUp.data.session!.refresh_token,
  });
  await staleClient.auth.reauthenticate();
  await sleep(400);
  const staleNonce = latestCodeFor(staleEmail);
  await check(t, "a nonce arrives before the session ends", Boolean(staleNonce), `log=${LOG}`);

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
  const needsNonceBody: any = await needsNonce.json();
  await check(t, "a password change without a recent sign-in demands a nonce",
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
  const wrongNonceBody: any = await wrongNonce.json();
  await check(t, "a wrong nonce is rejected",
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
    await check(t, "the emailed nonce authorises the change", rightNonce.status === 200,
      `status=${rightNonce.status} ${JSON.stringify(await rightNonce.json().catch(() => null))}`);

    const staleNewPw = await client()
      .auth.signInWithPassword({ email: staleEmail, password: "stale-second-password" });
    await check(t, "the nonce-authorised password works", !staleNewPw.error, staleNewPw.error?.message);

    const replayNonce = await fetch(`${BASE_URL}/auth/v1/user`, {
      method: "PUT",
      headers: {
        apikey: ANON,
        authorization: `Bearer ${staleToken}`,
        "content-type": "application/json",
      },
      body: JSON.stringify({ password: "stale-third-password", nonce: staleNonce }),
    });
    await check(t, "a spent nonce cannot be reused", replayNonce.status === 422,
      `status=${replayNonce.status}`);
  }

  // A user with neither a real email nor a phone has nowhere to send a nonce.
  const anonReauthClient = client();
  const anonReauth = await anonReauthClient.auth.signInAnonymously();
  const anonReauthRes = await fetch(`${BASE_URL}/auth/v1/reauthenticate`, {
    headers: {
      apikey: ANON,
      authorization: `Bearer ${anonReauth.data.session!.access_token}`,
    },
  });
  await check(t, "reauthenticate refuses a user with no email or phone",
    anonReauthRes.status === 400, `status=${anonReauthRes.status}`);
});
