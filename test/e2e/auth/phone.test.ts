/**
 * Phone auth: signup with SMS confirmation, password sign-in gating on
 * confirmation, passwordless phone OTP, SMS reauthentication, phone change,
 * and malformed-number rejection.
 */
import { test } from "node:test";
import {
  client, check, sleep, latestSmsFor, BASE_URL, ANON, RUN_HEADERS, LOG,
} from "../helpers.ts";

test("phone", async (t) => {
  const phoneNumber = `+1555${String(Math.floor(Math.random() * 10_000_000)).padStart(7, "0")}`;
  const phonePassword = "phone-account-password";
  const phoneClient = client();

  const phoneSignUp = await phoneClient.auth.signUp({
    phone: phoneNumber,
    password: phonePassword,
  });
  await check(t, "phone signUp succeeds", !phoneSignUp.error, phoneSignUp.error?.message);
  await check(t, "phone signUp returns no session yet", !phoneSignUp.data?.session,
    JSON.stringify(phoneSignUp.data?.session));
  await check(t, "the user reports its phone number", phoneSignUp.data?.user?.phone === phoneNumber,
    phoneSignUp.data?.user?.phone);
  await check(t, "a phone-only user reports no email", phoneSignUp.data?.user?.email === "",
    JSON.stringify(phoneSignUp.data?.user?.email));

  const beforeConfirm = await client().auth.signInWithPassword({
    phone: phoneNumber,
    password: phonePassword,
  });
  await check(t, "an unconfirmed number cannot sign in", Boolean(beforeConfirm.error),
    JSON.stringify(beforeConfirm.data?.session));

  await sleep(400);
  const smsCode = latestSmsFor(phoneNumber);
  await check(t, "a code was sent by SMS", Boolean(smsCode), `log=${LOG}`);

  if (smsCode) {
    const wrongSms = await phoneClient.auth.verifyOtp({
      phone: phoneNumber,
      token: smsCode === "000000" ? "000001" : "000000",
      type: "sms",
    });
    await check(t, "a wrong SMS code is rejected", Boolean(wrongSms.error), JSON.stringify(wrongSms.data));

    const confirmed = await phoneClient.auth.verifyOtp({
      phone: phoneNumber,
      token: smsCode,
      type: "sms",
    });
    await check(t, "verifying the SMS code returns a session", Boolean(confirmed.data?.session),
      confirmed.error?.message);
    await check(t, "the number is marked confirmed", Boolean(confirmed.data?.user?.phone_confirmed_at),
      JSON.stringify(confirmed.data?.user?.phone_confirmed_at));

    const afterConfirm = await client().auth.signInWithPassword({
      phone: phoneNumber,
      password: phonePassword,
    });
    await check(t, "a confirmed number signs in with a password", !afterConfirm.error,
      afterConfirm.error?.message);
    await check(t, "phone sign-in claims are well formed",
      afterConfirm.data?.session?.access_token?.split(".").length === 3);
  }

  // A second signup on the same number must be refused.
  const dupPhone = await client().auth.signUp({ phone: phoneNumber, password: "another-password" });
  await check(t, "a duplicate phone signup is rejected", Boolean(dupPhone.error),
    JSON.stringify(dupPhone.data));

  // Passwordless phone OTP for a known number.
  const otpPhoneRes = await phoneClient.auth.signInWithOtp({ phone: phoneNumber });
  await check(t, "phone OTP request succeeds", !otpPhoneRes.error, otpPhoneRes.error?.message);
  await sleep(400);
  const secondSms = latestSmsFor(phoneNumber);
  await check(t, "a fresh SMS code arrives", Boolean(secondSms) && secondSms !== smsCode,
    `${smsCode} -> ${secondSms}`);

  if (secondSms) {
    const smsSignIn = await phoneClient.auth.verifyOtp({
      phone: phoneNumber,
      token: secondSms,
      type: "sms",
    });
    await check(t, "phone OTP sign-in returns a session", Boolean(smsSignIn.data?.session),
      smsSignIn.error?.message);

    // Reauthentication for a phone-only account goes out by SMS.
    const phoneReauth = await fetch(`${BASE_URL}/auth/v1/reauthenticate`, {
      headers: {
        apikey: ANON,
        authorization: `Bearer ${smsSignIn.data.session!.access_token}`,
        ...RUN_HEADERS,
      },
    });
    await check(t, "reauthenticate reaches a phone-only user", phoneReauth.status === 200,
      `status=${phoneReauth.status}`);
    const phoneReauthBody: any = await phoneReauth.json();
    await check(t, "phone reauthentication reports a message id",
      Boolean(phoneReauthBody.message_id), JSON.stringify(phoneReauthBody));
    await sleep(400);
    const phoneNonce = latestSmsFor(phoneNumber);
    await check(t, "a reauthentication code arrives by SMS",
      Boolean(phoneNonce) && phoneNonce !== secondSms, `${secondSms} -> ${phoneNonce}`);

    // --- phone change ----------------------------------------------------
    const newNumber = `+1666${String(Math.floor(Math.random() * 10_000_000)).padStart(7, "0")}`;
    await phoneClient.auth.setSession({
      access_token: smsSignIn.data.session!.access_token,
      refresh_token: smsSignIn.data.session!.refresh_token,
    });
    const phoneChange = await phoneClient.auth.updateUser({ phone: newNumber });
    await check(t, "a phone change is accepted", !phoneChange.error, phoneChange.error?.message);
    await check(t, "the number does not switch before confirmation",
      phoneChange.data?.user?.phone === phoneNumber, phoneChange.data?.user?.phone);

    await sleep(400);
    const changeSms = latestSmsFor(newNumber);
    await check(t, "the confirmation goes to the new number", Boolean(changeSms), `log=${LOG}`);

    if (changeSms) {
      const confirmedChange = await phoneClient.auth.verifyOtp({
        phone: newNumber,
        token: changeSms,
        type: "phone_change",
      });
      await check(t, "confirming applies the new number",
        confirmedChange.data?.user?.phone === newNumber,
        confirmedChange.error?.message ?? confirmedChange.data?.user?.phone);
    }
  }

  const badNumber = await client().auth.signUp({ phone: "12", password: "short-number" });
  await check(t, "a malformed phone number is rejected", Boolean(badNumber.error),
    JSON.stringify(badNumber.data));

  const phoneSettings: any = await (
    await fetch(`${BASE_URL}/auth/v1/settings`, { headers: { apikey: ANON } })
  ).json();
  await check(t, "settings advertise phone support", phoneSettings.external?.phone === true,
    JSON.stringify(phoneSettings.external?.phone));
});
