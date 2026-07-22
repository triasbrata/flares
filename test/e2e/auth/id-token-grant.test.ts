/**
 * Native sign-in (grant_type=id_token). A real Google ID token cannot be
 * minted from here, so the success path stays a third-party exclusion, like
 * the OAuth code exchange. What is checked is everything on this side:
 * parameter validation, the rejection of a forged token, and the OAuth
 * error envelope.
 */
import { test } from "node:test";
import { client, check, BASE_URL, ANON } from "../helpers.ts";

test("id-token-grant", async (t) => {
  const supabase = client();

  const badIdToken = await supabase.auth.signInWithIdToken({
    provider: "google",
    token: "not-a-real-id-token",
  });
  await check(t, "a forged ID token is rejected", Boolean(badIdToken.error),
    JSON.stringify(badIdToken.data));

  const rawBadIdToken = await fetch(`${BASE_URL}/auth/v1/token?grant_type=id_token`, {
    method: "POST",
    headers: { apikey: ANON, "content-type": "application/json" },
    body: JSON.stringify({ provider: "google", id_token: "not-a-real-id-token" }),
  });
  await check(t, "a forged ID token answers 400", rawBadIdToken.status === 400,
    `status=${rawBadIdToken.status}`);
  const rawBadIdTokenBody: any = await rawBadIdToken.json();
  await check(t, "id_token failures say Bad ID token in the OAuth envelope",
    rawBadIdTokenBody.error_description === "Bad ID token",
    JSON.stringify(rawBadIdTokenBody));

  const missingIdToken = await fetch(`${BASE_URL}/auth/v1/token?grant_type=id_token`, {
    method: "POST",
    headers: { apikey: ANON, "content-type": "application/json" },
    body: JSON.stringify({ provider: "google" }),
  });
  const missingIdTokenBody: any = await missingIdToken.json();
  await check(t, "a missing id_token is called out",
    missingIdToken.status === 400 && missingIdTokenBody.error_description === "id_token required",
    JSON.stringify(missingIdTokenBody));

  const missingProvider = await fetch(`${BASE_URL}/auth/v1/token?grant_type=id_token`, {
    method: "POST",
    headers: { apikey: ANON, "content-type": "application/json" },
    body: JSON.stringify({ id_token: "whatever" }),
  });
  const missingProviderBody: any = await missingProvider.json();
  await check(t, "a missing provider is called out",
    missingProvider.status === 400 &&
      missingProviderBody.error_description === "provider or client_id and issuer required",
    JSON.stringify(missingProviderBody));

  // Apple issues ID tokens; a forged one must be rejected the same way.
  const appleBadIdToken = await fetch(`${BASE_URL}/auth/v1/token?grant_type=id_token`, {
    method: "POST",
    headers: { apikey: ANON, "content-type": "application/json" },
    body: JSON.stringify({ provider: "apple", id_token: "not-a-real-id-token" }),
  });
  const appleBadIdTokenBody: any = await appleBadIdToken.json();
  await check(t, "a forged Apple ID token answers 400 with Bad ID token",
    appleBadIdToken.status === 400 && appleBadIdTokenBody.error_description === "Bad ID token",
    JSON.stringify(appleBadIdTokenBody));

  // GitHub issues no ID tokens; the grant must refuse it like GoTrue does.
  const githubIdToken = await fetch(`${BASE_URL}/auth/v1/token?grant_type=id_token`, {
    method: "POST",
    headers: { apikey: ANON, "content-type": "application/json" },
    body: JSON.stringify({ provider: "github", id_token: "whatever" }),
  });
  await check(t, "a provider without ID tokens is refused", githubIdToken.status === 400,
    `status=${githubIdToken.status}`);

  const unknownIdTokenProvider = await fetch(`${BASE_URL}/auth/v1/token?grant_type=id_token`, {
    method: "POST",
    headers: { apikey: ANON, "content-type": "application/json" },
    body: JSON.stringify({ provider: "facebook", id_token: "whatever" }),
  });
  await check(t, "an unconfigured id_token provider is refused", unknownIdTokenProvider.status === 400,
    `status=${unknownIdTokenProvider.status}`);
});
