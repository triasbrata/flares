import type { GotrueContext } from "../container";

/** The caller's address as Cloudflare reports it; rate-limit keys use this. */
export function clientIp(c: GotrueContext): string {
  return c.req.header("cf-connecting-ip") ?? "unknown";
}

/**
 * A path parameter the route pattern guarantees. The generic router type
 * cannot know the pattern, so this narrows `string | undefined` to `string`.
 */
export function pathParam(c: GotrueContext, name: string): string {
  return c.req.param(name) ?? "";
}

/**
 * Reads a JSON body, treating a missing or malformed one as `{}` — GoTrue
 * validates fields, not envelopes.
 */
export function readJson<T extends object>(c: GotrueContext): Promise<Partial<T>> {
  return c.req.json<T>().catch(() => ({}) as Partial<T>);
}
