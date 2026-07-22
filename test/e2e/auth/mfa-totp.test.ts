/**
 * MFA (TOTP): enrolment, challenge/verify, aal2 claims, replay protection,
 * cross-user isolation, and unenrolment. Codes are computed with an
 * independent TOTP implementation (helpers.totpNow), so a bug that affected
 * both sign and verify would not cancel itself out.
 */
import { test } from "node:test";
import { client, check, claimsOf, totpNow, BASE_URL, ANON } from "../helpers.ts";

test("mfa-totp", async (t) => {
  const mfaEmail = `mfa-${crypto.randomUUID()}@example.com`;
  const mfaClient = client();
  const mfaSignUp = await mfaClient.auth.signUp({ email: mfaEmail, password: "mfa-account-pass" });
  await mfaClient.auth.setSession({
    access_token: mfaSignUp.data.session!.access_token,
    refresh_token: mfaSignUp.data.session!.refresh_token,
  });

  await check(t, "a fresh session is aal1", claimsOf(mfaSignUp.data.session!.access_token).aal === "aal1",
    claimsOf(mfaSignUp.data.session!.access_token).aal);

  const enrolled = await mfaClient.auth.mfa.enroll({
    factorType: "totp",
    friendlyName: "my-phone",
  });
  await check(t, "enrolling a TOTP factor succeeds", !enrolled.error, enrolled.error?.message);
  await check(t, "enrolment returns a secret", Boolean(enrolled.data?.totp?.secret));
  await check(t, "enrolment returns an otpauth URI",
    (enrolled.data?.totp?.uri ?? "").startsWith("otpauth://totp/"), enrolled.data?.totp?.uri);

  const factorId = enrolled.data!.id;
  const secret = enrolled.data!.totp.secret;

  const listed = await mfaClient.auth.mfa.listFactors();
  await check(t, "the factor is listed as unverified",
    listed.data?.totp?.length === 0 || listed.data?.all?.[0]?.status === "unverified",
    JSON.stringify(listed.data));

  const dupName = await mfaClient.auth.mfa.enroll({ factorType: "totp", friendlyName: "my-phone" });
  await check(t, "a duplicate friendly name is rejected", Boolean(dupName.error), JSON.stringify(dupName.data));

  const challenge = await mfaClient.auth.mfa.challenge({ factorId });
  await check(t, "a challenge can be opened", !challenge.error, challenge.error?.message);

  const wrongCode = await mfaClient.auth.mfa.verify({
    factorId,
    challengeId: challenge.data!.id,
    code: "000000",
  });
  await check(t, "a wrong TOTP code is rejected", Boolean(wrongCode.error), JSON.stringify(wrongCode.data));

  const goodChallenge = await mfaClient.auth.mfa.challenge({ factorId });
  const verified = await mfaClient.auth.mfa.verify({
    factorId,
    challengeId: goodChallenge.data!.id,
    code: totpNow(secret),
  });
  await check(t, "a correct TOTP code verifies", !verified.error, verified.error?.message);
  await check(t, "verification returns a new access token", Boolean(verified.data?.access_token));
  await check(t, "the new token is aal2", claimsOf(verified.data!.access_token).aal === "aal2",
    claimsOf(verified.data!.access_token).aal);
  await check(t, "the token records the method used",
    claimsOf(verified.data!.access_token).amr?.[0]?.method === "totp",
    JSON.stringify(claimsOf(verified.data!.access_token).amr));

  const replayChallenge = await mfaClient.auth.mfa.verify({
    factorId,
    challengeId: goodChallenge.data!.id,
    code: totpNow(secret),
  });
  await check(t, "a spent challenge cannot be reused", Boolean(replayChallenge.error),
    JSON.stringify(replayChallenge.data));

  const afterVerify = await mfaClient.auth.mfa.listFactors();
  await check(t, "the factor is now verified",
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
    headers: { apikey: ANON, authorization: `Bearer ${stranger.data.session!.access_token}` },
  });
  await check(t, "another user cannot challenge someone else's factor", stolen.status === 404,
    `status=${stolen.status}`);

  const unenrolled = await mfaClient.auth.mfa.unenroll({ factorId });
  await check(t, "a factor can be unenrolled", !unenrolled.error, unenrolled.error?.message);

  const afterUnenroll = await mfaClient.auth.mfa.listFactors();
  await check(t, "the factor is gone after unenrolling",
    !(afterUnenroll.data?.totp ?? []).some((f) => f.id === factorId),
    JSON.stringify(afterUnenroll.data));
});
