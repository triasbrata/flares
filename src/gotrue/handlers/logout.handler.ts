import { requireClaims } from "../../lib/jwt";
import type { GotrueContext } from "../container";

/**
 * POST /logout?scope=global|local|others
 *
 * Always 204, like GoTrue — a sign-out must not fail in a way that leaves the
 * client believing it is still signed in.
 */
export const logout = async (c: GotrueContext) => {
  const { sessions, auth } = c.var.svc;
  const claims = await requireClaims(auth, c.req.header("authorization"));
  const scope = c.req.query("scope") ?? "global";

  if (scope === "global") {
    await sessions.revokeUserSessions(claims.sub);
  } else if (scope === "others") {
    await sessions.revokeUserSessions(claims.sub, { exceptSessionId: claims.session_id });
  } else if (claims.session_id) {
    await sessions.revokeSession(claims.session_id);
  }

  return c.body(null, 204);
};
