import type { Env } from "../env";

/**
 * Resolves `redirect_to` against the allowed set, falling back to SITE_URL.
 *
 * This is the single most dangerous parameter in the OAuth flow: whatever it
 * names is where the session tokens are delivered. An unvalidated value hands
 * any caller a working account takeover, so anything not explicitly allowed is
 * replaced rather than rejected — GoTrue behaves the same way.
 */
export function resolveRedirect(env: Env, requested: string | undefined): string {
  const fallback = env.SITE_URL ?? env.GOTRUE_URL;
  if (!requested) return fallback;

  let target: URL;
  try {
    target = new URL(requested);
  } catch {
    return fallback;
  }

  const allowed = [env.SITE_URL, env.GOTRUE_URL, ...(env.ADDITIONAL_REDIRECT_URLS ?? "")
    .split(",")
    .map((s: string) => s.trim())
    .filter(Boolean)];

  for (const entry of allowed) {
    if (!entry) continue;
    let base: URL;
    try {
      base = new URL(entry);
    } catch {
      continue;
    }
    // Compare origins, not prefixes: a string prefix check would let
    // https://site.example.com.attacker.test through.
    if (base.origin === target.origin) return target.toString();
  }

  return fallback;
}
