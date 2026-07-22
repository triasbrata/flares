/**
 * Anonymous sign-in: the is_anonymous flag on user and claims, empty email,
 * provider bookkeeping, refresh, and distinct users per sign-in.
 */
import { test } from "node:test";
import { client, check, claimsOf } from "../helpers.ts";

test("anonymous", async (t) => {
  const anonClient = client();
  const anonIn = await anonClient.auth.signInAnonymously({ options: { data: { seat: "12A" } } });
  await check(t, "signInAnonymously succeeds", !anonIn.error, anonIn.error?.message);
  await check(t, "anonymous user is flagged", anonIn.data?.user?.is_anonymous === true,
    JSON.stringify(anonIn.data?.user));
  await check(t, "anonymous user reports no email", anonIn.data?.user?.email === "",
    JSON.stringify(anonIn.data?.user?.email));
  await check(t, "anonymous user has no email_confirmed_at",
    anonIn.data?.user?.email_confirmed_at === null,
    JSON.stringify(anonIn.data?.user?.email_confirmed_at));
  await check(t, "anonymous app_metadata records provider",
    anonIn.data?.user?.app_metadata?.provider === "anonymous",
    JSON.stringify(anonIn.data?.user?.app_metadata));
  await check(t, "anonymous user keeps user_metadata", anonIn.data?.user?.user_metadata?.seat === "12A",
    JSON.stringify(anonIn.data?.user?.user_metadata));

  const anonSession = anonIn.data.session!;
  const anonClaims = claimsOf(anonSession.access_token);
  await check(t, "anonymous access token claims is_anonymous", anonClaims.is_anonymous === true,
    JSON.stringify(anonClaims));
  await check(t, "anonymous user still gets the authenticated role",
    anonClaims.role === "authenticated", JSON.stringify(anonClaims.role));

  const anonRefreshed = await anonClient.auth.refreshSession({
    refresh_token: anonSession.refresh_token,
  });
  await check(t, "anonymous session refreshes", !anonRefreshed.error, anonRefreshed.error?.message);

  const secondAnon = await anonClient.auth.signInAnonymously();
  await check(t, "a second anonymous sign-in gets a distinct user",
    secondAnon.data?.user?.id && secondAnon.data.user.id !== anonIn.data?.user?.id,
    secondAnon.error?.message);
});
