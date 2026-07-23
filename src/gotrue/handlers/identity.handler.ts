import { BASE_PATH } from "../../auth";
import { requireClaims } from "../../lib/jwt";
import type { GotrueContainer, GotrueContext } from "../container";
import { errors } from "../errors";
import { resolveRedirect } from "../redirect";
import { isSocialProvider } from "../services/oauth.service";
import { pathParam } from "./http";

/** /user/identities endpoints: link another provider, unlink one. */
export class IdentityHandler {
  constructor(private readonly ctn: GotrueContainer) {}

  /**
   * GET /user/identities/authorize — links another provider to the signed-in
   * account, rather than signing in as a separate one.
   */
  authorize = async (c: GotrueContext) => {
    const { oauth, sessions, auth, cfg } = this.ctn;
    const claims = await requireClaims(auth, c.req.header("authorization"));
    const provider = c.req.query("provider");

    if (!isSocialProvider(provider)) {
      throw errors.badRequest("validation_failed", `Unsupported provider: ${provider ?? ""}`);
    }
    if (!oauth.providerEnabled(provider)) {
      throw errors.badRequest(
        "provider_disabled",
        `Provider ${provider} is not enabled on this instance`,
      );
    }
    if (!claims.session_id) {
      throw errors.unauthorized("no_authorization", "This endpoint requires an active session");
    }

    const sessionRow = await sessions.getSessionRow(claims.session_id);
    if (!sessionRow) {
      throw errors.unauthorized("session_not_found", "Session not found");
    }

    const redirectTo = resolveRedirect(cfg, c.req.query("redirect_to"));
    const flowId = await oauth.startFlow({
      provider,
      redirectTo,
      codeChallenge: c.req.query("code_challenge"),
      codeChallengeMethod: c.req.query("code_challenge_method"),
    });
    const callback = `${cfg.GOTRUE_URL}${BASE_PATH}/callback?flow=${flowId}`;

    const url = await oauth.linkAuthorizeUrl({
      provider,
      callbackURL: callback,
      sessionToken: sessionRow.token,
    });
    return c.redirect(url, 302);
  };

  /** DELETE /user/identities/:identityId — unlinks a provider. */
  unlink = async (c: GotrueContext) => {
    const { users, auth } = this.ctn;
    const claims = await requireClaims(auth, c.req.header("authorization"));
    await users.unlinkIdentity(claims.sub, pathParam(c, "identityId"));
    return c.json(await users.userResponse(claims.sub));
  };
}
