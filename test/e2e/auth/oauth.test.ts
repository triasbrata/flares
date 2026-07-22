/**
 * OAuth authorize flow, this side of the redirect. The provider round trip
 * itself cannot run here: it needs real credentials and a real consent
 * screen (see oauth-live.ts for the live-credential check).
 */
import { test } from "node:test";
import { check, BASE_URL, ANON } from "../helpers.ts";

test("oauth", async (t) => {
  const settings: any = await (await fetch(`${BASE_URL}/auth/v1/settings`, { headers: { apikey: ANON } })).json();
  await check(t, "configured providers are advertised",
    settings.external?.google === true && settings.external?.github === true &&
      settings.external?.apple === true,
    JSON.stringify(settings.external));

  const authorize = await fetch(
    `${BASE_URL}/auth/v1/authorize?provider=google&redirect_to=${encodeURIComponent("http://localhost:3000/done")}`,
    { headers: { apikey: ANON }, redirect: "manual" },
  );
  await check(t, "/authorize redirects to the provider", authorize.status === 302,
    `status=${authorize.status}`);

  const providerUrl = new URL(authorize.headers.get("location") ?? "http://invalid.test");
  await check(t, "the redirect targets Google", providerUrl.hostname === "accounts.google.com",
    providerUrl.toString());
  // CI may run this against a Worker configured with a real Google client id,
  // so the expected value comes from the environment when one is supplied.
  const expectedGoogleClientId = process.env.GOOGLE_CLIENT_ID ?? "test-google-client-id";
  await check(t, "the provider request carries our client id",
    providerUrl.searchParams.get("client_id") === expectedGoogleClientId,
    providerUrl.searchParams.get("client_id") ?? "");
  await check(t, "the provider redirect_uri points back at this Worker",
    providerUrl.searchParams.get("redirect_uri") === `${BASE_URL}/auth/v1/callback/google`,
    providerUrl.searchParams.get("redirect_uri") ?? "");
  await check(t, "the provider request carries state", Boolean(providerUrl.searchParams.get("state")));

  const appleAuthorize = await fetch(
    `${BASE_URL}/auth/v1/authorize?provider=apple&redirect_to=${encodeURIComponent("http://localhost:3000/done")}`,
    { headers: { apikey: ANON }, redirect: "manual" },
  );
  const appleUrl = new URL(appleAuthorize.headers.get("location") ?? "http://invalid.test");
  await check(t, "apple /authorize redirects to Apple",
    appleAuthorize.status === 302 && appleUrl.hostname === "appleid.apple.com",
    `status=${appleAuthorize.status} location=${appleUrl}`);
  const expectedAppleClientId = process.env.APPLE_CLIENT_ID ?? "test-apple-client-id";
  await check(t, "the Apple request carries our client id",
    appleUrl.searchParams.get("client_id") === expectedAppleClientId,
    appleUrl.searchParams.get("client_id") ?? "");
  // Apple delivers its callback with a cross-site POST, not a GET.
  await check(t, "the Apple request asks for form_post",
    appleUrl.searchParams.get("response_mode") === "form_post",
    appleUrl.searchParams.get("response_mode") ?? "");
  await check(t, "the Apple redirect_uri points back at this Worker",
    appleUrl.searchParams.get("redirect_uri") === `${BASE_URL}/auth/v1/callback/apple`,
    appleUrl.searchParams.get("redirect_uri") ?? "");

  const unknownProvider = await fetch(`${BASE_URL}/auth/v1/authorize?provider=facebook`, {
    headers: { apikey: ANON },
    redirect: "manual",
  });
  await check(t, "an unsupported provider is rejected", unknownProvider.status === 400,
    `status=${unknownProvider.status}`);
});
