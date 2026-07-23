/**
 * Magic link / email OTP: code issue and consume, wrong-code and replay
 * rejection, superseding codes, shouldCreateUser:false, and the emailed
 * GET /verify link (redirect fragment + spent-link error).
 *
 * The console mailer prints the message to the dev server log; reading the
 * code back from there keeps the test on the same path a real inbox would.
 */
import { test } from "node:test";
import {
  client, check, sleep, latestCodeFor, latestMailBlockFor, LOG, RUN_HEADERS,
} from "../helpers.ts";

test("email-otp", async (t) => {
  const otpEmail = `otp-${crypto.randomUUID()}@example.com`;
  const otpClient = client();

  const otpRequest = await otpClient.auth.signInWithOtp({ email: otpEmail });
  await check(t, "signInWithOtp accepts a new address", !otpRequest.error, otpRequest.error?.message);

  await sleep(400);
  const code = latestCodeFor(otpEmail);
  await check(t, "a six-digit code was emailed", Boolean(code), `log=${LOG}`);

  if (code) {
    const wrongCode = await otpClient.auth.verifyOtp({
      email: otpEmail,
      token: code === "000000" ? "000001" : "000000",
      type: "email",
    });
    await check(t, "a wrong code is rejected", Boolean(wrongCode.error), JSON.stringify(wrongCode.data));

    const verified = await otpClient.auth.verifyOtp({ email: otpEmail, token: code, type: "email" });
    await check(t, "verifyOtp returns a session", Boolean(verified.data?.session), verified.error?.message);
    await check(t, "OTP sign-in confirms the email",
      Boolean(verified.data?.user?.email_confirmed_at), JSON.stringify(verified.data?.user));
    await check(t, "OTP user carries the right email", verified.data?.user?.email === otpEmail);

    const replayCode = await otpClient.auth.verifyOtp({
      email: otpEmail,
      token: code,
      type: "email",
    });
    await check(t, "a spent code cannot be reused", Boolean(replayCode.error), JSON.stringify(replayCode.data));
  }

  // A second request for a known address must supersede the previous code.
  await otpClient.auth.signInWithOtp({ email: otpEmail });
  await sleep(400);
  const secondCode = latestCodeFor(otpEmail);
  await check(t, "a repeat request issues a different code", secondCode && secondCode !== code,
    `${code} -> ${secondCode}`);

  // create_user: false must not register an unknown address.
  const unknown = `nobody-${crypto.randomUUID()}@example.com`;
  const noCreate = await otpClient.auth.signInWithOtp({
    email: unknown,
    options: { shouldCreateUser: false },
  });
  await check(t, "shouldCreateUser:false still answers 200", !noCreate.error, noCreate.error?.message);
  await check(t, "shouldCreateUser:false sends nothing", latestCodeFor(unknown) === null);

  // --- emailed link (GET /verify) ---------------------------------------
  const linkEmail = `link-${crypto.randomUUID()}@example.com`;
  await otpClient.auth.signInWithOtp({ email: linkEmail });
  await sleep(400);
  const linkBlock = latestMailBlockFor(linkEmail);
  const link = linkBlock?.match(/(http:\/\/\S*\/verify\?\S+)/)?.[1];
  await check(t, "the email contains a verify link", Boolean(link), linkBlock?.slice(0, 200));

  if (link) {
    const res = await fetch(link, { redirect: "manual", headers: RUN_HEADERS });
    await check(t, "GET /verify redirects", res.status === 302, `status=${res.status}`);
    const location = res.headers.get("location") ?? "";
    const fragment = new URLSearchParams(location.split("#")[1] ?? "");
    await check(t, "tokens are returned in the BASE_URL fragment",
      Boolean(fragment.get("access_token") && fragment.get("refresh_token")), location);
    await check(t, "the fragment declares a bearer token", fragment.get("token_type") === "bearer");

    const replayLink = await fetch(link, { redirect: "manual", headers: RUN_HEADERS });
    const replayFragment = new URLSearchParams(
      (replayLink.headers.get("location") ?? "").split("#")[1] ?? "",
    );
    await check(t, "a spent link redirects with an error", Boolean(replayFragment.get("error")),
      replayLink.headers.get("location") ?? "");
  }
});
