/**
 * redirect_to must not be attacker-controlled: unlisted origins are replaced,
 * look-alike origins do not pass as prefix matches, allowed origins are
 * honoured.
 */
import { test } from "node:test";
import { check, BASE_URL, RUN_HEADERS } from "../helpers.ts";

test("redirects", async (t) => {
  const evil = "https://attacker.test/steal";
  const evilVerify = await fetch(
    `${BASE_URL}/auth/v1/verify?token=bogus&type=magiclink&redirect_to=${encodeURIComponent(evil)}`,
    { redirect: "manual", headers: RUN_HEADERS },
  );
  const evilTarget = evilVerify.headers.get("location") ?? "";
  await check(t, "an unlisted redirect_to is replaced, not honoured",
    !evilTarget.startsWith("https://attacker.test"), evilTarget);

  const lookalike = "http://localhost:3000.attacker.test/steal";
  const lookalikeVerify = await fetch(
    `${BASE_URL}/auth/v1/verify?token=bogus&type=magiclink&redirect_to=${encodeURIComponent(lookalike)}`,
    { redirect: "manual", headers: RUN_HEADERS },
  );
  await check(t, "a look-alike origin is not accepted as a prefix match",
    !(lookalikeVerify.headers.get("location") ?? "").startsWith("http://localhost:3000.attacker.test"),
    lookalikeVerify.headers.get("location") ?? "");

  const allowedVerify = await fetch(
    `${BASE_URL}/auth/v1/verify?token=bogus&type=magiclink&redirect_to=${encodeURIComponent("http://localhost:3000/ok")}`,
    { redirect: "manual", headers: RUN_HEADERS },
  );
  await check(t, "an allowed redirect_to is honoured",
    (allowedVerify.headers.get("location") ?? "").startsWith("http://localhost:3000/ok"),
    allowedVerify.headers.get("location") ?? "");
});
