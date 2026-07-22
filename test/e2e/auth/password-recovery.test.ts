/**
 * Password recovery: resetPasswordForEmail, no account enumeration, the
 * recovery code yielding a session that can set a new password, and a
 * passwordless (magic-link) user acquiring a password.
 */
import { test } from "node:test";
import { client, check, sleep, latestCodeFor } from "../helpers.ts";

test("password-recovery", async (t) => {
  const email = `recover-${crypto.randomUUID()}@example.com`;
  const recoverClient = client();
  await recoverClient.auth.signUp({ email, password: "forgotten-password" });

  const recovery = await recoverClient.auth.resetPasswordForEmail(email);
  await check(t, "resetPasswordForEmail succeeds", !recovery.error, recovery.error?.message);
  await sleep(400);
  const recoverCode = latestCodeFor(email);
  await check(t, "a recovery code was emailed", Boolean(recoverCode));

  const unknownRecovery = await recoverClient.auth.resetPasswordForEmail(
    `ghost-${crypto.randomUUID()}@example.com`,
  );
  await check(t, "recovery does not reveal unknown addresses", !unknownRecovery.error,
    unknownRecovery.error?.message);

  // --- recovery, end to end ----------------------------------------------
  if (recoverCode) {
    const recovered = await recoverClient.auth.verifyOtp({
      email,
      token: recoverCode,
      type: "recovery",
    });
    await check(t, "the recovery code yields a session", Boolean(recovered.data?.session),
      recovered.error?.message);

    await recoverClient.auth.setSession({
      access_token: recovered.data.session!.access_token,
      refresh_token: recovered.data.session!.refresh_token,
    });
    const reset = await recoverClient.auth.updateUser({ password: "brand-new-password" });
    await check(t, "a password can be set from a recovery session", !reset.error, reset.error?.message);

    const afterReset = await client()
      .auth.signInWithPassword({ email, password: "brand-new-password" });
    await check(t, "recovery completes end to end", !afterReset.error, afterReset.error?.message);
  }

  // A passwordless user must be able to acquire a password too.
  const magicOnly = `magic-${crypto.randomUUID()}@example.com`;
  await recoverClient.auth.signInWithOtp({ email: magicOnly });
  await sleep(400);
  const magicCode = latestCodeFor(magicOnly);
  if (magicCode) {
    const magicSession = await recoverClient.auth.verifyOtp({
      email: magicOnly,
      token: magicCode,
      type: "email",
    });
    await recoverClient.auth.setSession({
      access_token: magicSession.data.session!.access_token,
      refresh_token: magicSession.data.session!.refresh_token,
    });
    const setPw = await recoverClient.auth.updateUser({ password: "chosen-later-password" });
    await check(t, "a passwordless user can set a password", !setPw.error, setPw.error?.message);

    const usesIt = await client()
      .auth.signInWithPassword({ email: magicOnly, password: "chosen-later-password" });
    await check(t, "that password then works", !usesIt.error, usesIt.error?.message);
  }
});
