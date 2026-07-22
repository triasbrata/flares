/**
 * Rate limiting: repeated email-OTP requests from one address must
 * eventually answer 429. Uses its own client IP so the flood cannot poison
 * the rest of the run.
 */
import { test } from "node:test";
import { check, BASE_URL, ANON, FLOOD_HEADERS } from "../helpers.ts";

test("rate-limit", async (t) => {
  const floodTarget = `flood-${crypto.randomUUID()}@example.com`;
  let limited = false;
  for (let i = 0; i < 34; i++) {
    const res = await fetch(`${BASE_URL}/auth/v1/otp`, {
      method: "POST",
      headers: { apikey: ANON, "content-type": "application/json", ...FLOOD_HEADERS },
      body: JSON.stringify({ email: floodTarget }),
    });
    if (res.status === 429) {
      limited = true;
      break;
    }
  }
  await check(t, "repeated email requests are rate limited", limited);
});
