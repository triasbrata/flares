/**
 * Email change: rejection of a taken address, confirmation going to the new
 * address, and the switch only applying once confirmed.
 */
import { test } from "node:test";
import { client, check, sleep, latestCodeFor } from "../helpers.ts";

test("email-change", async (t) => {
  // An existing user whose address the change below must not be able to take.
  const takenAddress = `taken-${crypto.randomUUID()}@example.com`;
  await client().auth.signUp({ email: takenAddress, password: "taken-address-password" });

  const changeFrom = `from-${crypto.randomUUID()}@example.com`;
  const changeTo = `to-${crypto.randomUUID()}@example.com`;
  const changeClient = client();
  const changeSignUp = await changeClient.auth.signUp({
    email: changeFrom,
    password: "some-password-here",
  });
  await changeClient.auth.setSession({
    access_token: changeSignUp.data.session!.access_token,
    refresh_token: changeSignUp.data.session!.refresh_token,
  });

  const takenEmail = await changeClient.auth.updateUser({ email: takenAddress });
  await check(t, "changing to a taken address is rejected", Boolean(takenEmail.error),
    JSON.stringify(takenEmail.data));

  const requested = await changeClient.auth.updateUser({ email: changeTo });
  await check(t, "an email change is accepted", !requested.error, requested.error?.message);
  await check(t, "the address does not switch before confirmation",
    requested.data?.user?.email === changeFrom, requested.data?.user?.email);

  await sleep(400);
  const changeCode = latestCodeFor(changeTo);
  await check(t, "the confirmation goes to the new address", Boolean(changeCode));

  if (changeCode) {
    const confirmed = await changeClient.auth.verifyOtp({
      email: changeTo,
      token: changeCode,
      type: "email_change",
    });
    await check(t, "confirming applies the new address", confirmed.data?.user?.email === changeTo,
      confirmed.error?.message ?? confirmed.data?.user?.email);

    const oldAddress = await client()
      .auth.signInWithPassword({ email: changeFrom, password: "some-password-here" });
    await check(t, "the old address no longer signs in", Boolean(oldAddress.error),
      JSON.stringify(oldAddress.data));
  }
});
