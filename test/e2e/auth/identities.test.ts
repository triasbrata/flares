/**
 * Identities: the email identity a password user carries, unlink guards
 * (last identity, unknown identity), and linking redirects for a signed-in
 * user.
 */
import { test } from "node:test";
import { client, check, BASE_URL, ANON } from "../helpers.ts";

test("identities", async (t) => {
  const idEmail = `ident-${crypto.randomUUID()}@example.com`;
  const idClient = client();
  const idSignUp = await idClient.auth.signUp({ email: idEmail, password: "identity-password" });
  const accessToken = idSignUp.data.session!.access_token;
  await idClient.auth.setSession({
    access_token: accessToken,
    refresh_token: idSignUp.data.session!.refresh_token,
  });

  const withIdentities = await idClient.auth.getUser(accessToken);
  const identities = withIdentities.data?.user?.identities ?? [];
  await check(t, "a password user reports one identity", identities.length === 1,
    JSON.stringify(identities));
  await check(t, "the credential identity is reported as email", identities[0]?.provider === "email",
    identities[0]?.provider);
  await check(t, "the identity carries its own id and user_id",
    Boolean(identities[0]?.identity_id && identities[0]?.user_id === withIdentities.data?.user?.id),
    JSON.stringify(identities[0]));

  const unlinkLast = await fetch(
    `${BASE_URL}/auth/v1/user/identities/${identities[0]?.identity_id}`,
    {
      method: "DELETE",
      headers: { apikey: ANON, authorization: `Bearer ${accessToken}` },
    },
  );
  await check(t, "unlinking the only identity is refused", unlinkLast.status === 422,
    `status=${unlinkLast.status}`);

  const unlinkMissing = await fetch(`${BASE_URL}/auth/v1/user/identities/does-not-exist`, {
    method: "DELETE",
    headers: { apikey: ANON, authorization: `Bearer ${accessToken}` },
  });
  await check(t, "unlinking an unknown identity is a 404", unlinkMissing.status === 404,
    `status=${unlinkMissing.status}`);

  const linkUnknownProvider = await fetch(
    `${BASE_URL}/auth/v1/user/identities/authorize?provider=facebook`,
    {
      headers: { apikey: ANON, authorization: `Bearer ${accessToken}` },
      redirect: "manual",
    },
  );
  await check(t, "linking an unsupported provider is rejected", linkUnknownProvider.status === 400,
    `status=${linkUnknownProvider.status}`);

  const linkGoogle = await fetch(
    `${BASE_URL}/auth/v1/user/identities/authorize?provider=google`,
    {
      headers: { apikey: ANON, authorization: `Bearer ${accessToken}` },
      redirect: "manual",
    },
  );
  await check(t, "linking redirects to the provider", linkGoogle.status === 302,
    `status=${linkGoogle.status}`);
  await check(t, "the link redirect targets Google",
    (linkGoogle.headers.get("location") ?? "").startsWith("https://accounts.google.com"),
    linkGoogle.headers.get("location") ?? "");
});
