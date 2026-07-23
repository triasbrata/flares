import { BASE_PATH } from "../../auth";
import type { GotrueContainer, GotrueContext } from "../container";
import { errors } from "../errors";
import { resolveRedirect } from "../redirect";
import { isSocialProvider } from "../services/oauth.service";

/** GET /authorize and GET /callback — the social sign-in round trip. */
export class OauthHandler {
  constructor(private readonly ctn: GotrueContainer) {}

  /**
   * GET /authorize — starts an OAuth sign-in.
   *
   * `redirect_to` is checked against SITE_URL: an unchecked value here is an
   * open redirect, and worse, it is where the session tokens get delivered.
   */
  authorize = async (c: GotrueContext) => {
    const { oauth, cfg } = this.ctn;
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

    const redirectTo = resolveRedirect(cfg, c.req.query("redirect_to"));
    const flowId = await oauth.startFlow({
      provider,
      redirectTo,
      codeChallenge: c.req.query("code_challenge"),
      codeChallengeMethod: c.req.query("code_challenge_method"),
    });

    const callback = `${cfg.GOTRUE_URL}${BASE_PATH}/callback?flow=${flowId}`;
    const scopes = c.req.query("scopes")?.split(/[\s,]+/).filter(Boolean);

    const url = await oauth.providerAuthorizeUrl({
      provider,
      callbackURL: callback,
      errorCallbackURL: callback,
      scopes,
    });
    return c.redirect(url, 302);
  };

  /**
   * GET /callback — where better-auth lands the browser once the provider
   * round trip is done, with its session cookie set.
   *
   * Delivery depends on what the client asked for at /authorize: a PKCE client
   * gets `?code=`, everything else gets tokens in the fragment. auth-js
   * defaults to the implicit flow, so the fragment is the common path.
   */
  callback = async (c: GotrueContext) => {
    const { oauth, sessions, users } = this.ctn;
    const flowId = c.req.query("flow");
    if (!flowId) {
      throw errors.badRequest("bad_oauth_state", "Missing flow state");
    }

    const flow = await oauth.loadFlow(flowId);

    const providerError = c.req.query("error") ?? c.req.query("error_description");
    if (providerError) {
      await oauth.markConsumed(flowId);
      return c.redirect(
        `${flow.redirectTo}#${new URLSearchParams({
          error: "server_error",
          error_description: providerError,
        })}`,
        302,
      );
    }

    // better-auth signs the user in by setting its session cookie on this
    // redirect, so the session is read back from the incoming request.
    const resolved = await sessions.resolveFromHeaders(c.req.raw.headers);
    if (!resolved?.session) {
      await oauth.markConsumed(flowId);
      return c.redirect(
        `${flow.redirectTo}#${new URLSearchParams({
          error: "server_error",
          error_description: "OAuth sign-in did not produce a session",
        })}`,
        302,
      );
    }

    // Anonymous users have no email to confirm, and the OAuth path must not
    // inherit the instance-wide autoconfirm stamp — skipEmailConfirm keeps the
    // patch to provider metadata and last sign-in only.
    await users.stampGotrueColumns(resolved.session.userId, {
      provider: flow.provider,
      signedIn: true,
      skipEmailConfirm: true,
    });

    if (flow.codeChallenge) {
      const authCode = await oauth.attachAuthCode(flowId, resolved.session.id);
      const url = new URL(flow.redirectTo);
      url.searchParams.set("code", authCode);
      return c.redirect(url.toString(), 302);
    }

    await oauth.markConsumed(flowId);
    const session = await sessions.issueSession(resolved.session.token);
    const fragment = new URLSearchParams({
      access_token: session.access_token,
      expires_in: String(session.expires_in),
      expires_at: String(session.expires_at),
      refresh_token: session.refresh_token,
      token_type: "bearer",
    });
    return c.redirect(`${flow.redirectTo}#${fragment.toString()}`, 302);
  };
}
