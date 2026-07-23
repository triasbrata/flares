import type { Context, Next } from "hono";

import type { Env } from "../env";
import { errors } from "../gotrue/errors";

/** Compares without leaking length or position through timing. */
export function safeEqual(a: string, b: string): boolean {
  const encoder = new TextEncoder();
  const left = encoder.encode(a);
  const right = encoder.encode(b);
  // Length differences are unavoidable to observe, but comparison itself stays
  // constant-time over the shorter buffer.
  let diff = left.length ^ right.length;
  for (let i = 0; i < Math.max(left.length, right.length); i++) {
    diff |= (left[i] ?? 0) ^ (right[i] ?? 0);
  }
  return diff === 0;
}

/**
 * Requires the `apikey` header supabase-js sends on every request. Upstream
 * this is Kong's job; here the Worker is the only thing in front of the
 * database, so it has to be enforced in-process.
 *
 * The key is a public identifier, not a secret — it stops casual traffic and
 * scanners, not a determined caller who has read the client bundle. Real
 * authorisation still comes from the access token.
 */
export function requireApiKey(exempt: readonly string[]) {
  return async (c: Context<{ Bindings: Env; Variables: { cfg?: Env } }>, next: Next) => {
    const path = new URL(c.req.url).pathname;
    if (exempt.some((prefix) => path === prefix || path.startsWith(`${prefix}/`))) {
      return next();
    }

    // Both the deployment env keys and any config-table override are accepted,
    // so rotating a key from the admin panel cannot lock out a caller still
    // holding the previous value (and a bad override cannot brick the gate).
    const cfg = c.get("cfg");
    const anonKeys = [c.env.ANON_KEY, cfg?.ANON_KEY].filter((k): k is string => Boolean(k));
    const serviceKeys = [c.env.SERVICE_ROLE_KEY, cfg?.SERVICE_ROLE_KEY].filter(
      (k): k is string => Boolean(k),
    );

    // Fail closed. A deployment with no keys configured would otherwise
    // silently accept every caller.
    if (anonKeys.length === 0 && serviceKeys.length === 0) {
      throw errors.internal("Server is missing ANON_KEY and SERVICE_ROLE_KEY");
    }

    // supabase-js sends the key as `apikey`; some tooling sends it as the
    // bearer token instead, which GoTrue also accepts.
    const header = c.req.header("apikey") ?? "";
    const authorization = c.req.header("authorization") ?? "";
    const bearer = authorization.toLowerCase().startsWith("bearer ")
      ? authorization.slice(7)
      : "";

    const presented = header || bearer;
    if (!presented) {
      throw errors.unauthorized("no_api_key", "No API key found in request");
    }

    const valid =
      anonKeys.some((k) => safeEqual(presented, k)) ||
      serviceKeys.some((k) => safeEqual(presented, k)) ||
      // A caller holding a valid access token is legitimate even if the key
      // header is absent; the token itself is verified downstream.
      Boolean(bearer && presented === bearer && bearer.split(".").length === 3);

    if (!valid) {
      throw errors.unauthorized("invalid_api_key", "Invalid API key");
    }

    return next();
  };
}
