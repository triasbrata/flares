import { normalizePhone } from "../../lib/sms";
import type { GotrueContainer, GotrueContext } from "../container";
import { errors } from "../errors";
import { isSocialProvider } from "../services/oauth.service";
import { clientIp, readJson } from "./http";

/**
 * POST /token?grant_type=...
 *
 * OAuth2-shaped endpoint: errors use the `{error, error_description}` envelope.
 */
export class TokenHandler {
  constructor(private readonly ctn: GotrueContainer) {}

  token = async (c: GotrueContext) => {
    const { sessions, oauth, rateLimit, cfg } = this.ctn;
    const grantType = c.req.query("grant_type");
    const body = await readJson<Record<string, string | undefined>>(c);

    if (grantType === "password") {
      if (!body.password) throw errors.invalidGrant("Invalid login credentials");

      if (body.phone) {
        if (cfg.ENABLE_PHONE !== "true") {
          throw errors.invalidGrant("Invalid login credentials");
        }
        await rateLimit.limitVerify("signin", normalizePhone(body.phone), clientIp(c));
        return c.json(
          await sessions.signInPhonePassword({ phone: body.phone, password: body.password }),
        );
      }

      if (!body.email) throw errors.invalidGrant("Invalid login credentials");
      await rateLimit.limitVerify("signin", body.email, clientIp(c));
      return c.json(
        await sessions.signInEmailPassword({ email: body.email, password: body.password }),
      );
    }

    if (grantType === "pkce") {
      if (!body.auth_code) {
        throw errors.invalidGrant("invalid flow state, no valid flow state found");
      }
      const { sessionId } = await oauth.exchangeAuthCode({
        authCode: body.auth_code,
        codeVerifier: body.code_verifier,
      });
      const sessionRow = await sessions.getSessionRow(sessionId);
      if (!sessionRow) {
        throw errors.invalidGrant("invalid flow state, no valid flow state found");
      }
      return c.json(await sessions.issueSession(sessionRow.token));
    }

    if (grantType === "refresh_token") {
      if (!body.refresh_token) {
        throw errors.invalidGrant("Invalid Refresh Token: Refresh Token Not Found");
      }
      return c.json(await sessions.rotateSession(body.refresh_token));
    }

    // grant_type=id_token — `signInWithIdToken()`: a native SDK hands the app
    // an ID token, and the app trades it here for a session.
    if (grantType === "id_token") {
      if (!body.id_token) throw errors.invalidRequest("id_token required");
      const provider = body.provider;
      if (!provider) throw errors.invalidRequest("provider or client_id and issuer required");
      if (!isSocialProvider(provider)) {
        // GoTrue routes unknown providers into its custom-OIDC path, which is
        // not offered here.
        throw errors.badRequest(
          "validation_failed",
          `Custom OIDC provider "${provider}" not allowed`,
        );
      }
      if (!oauth.providerEnabled(provider)) {
        throw errors.badRequest("provider_disabled", `Provider (${provider}) is not enabled`);
      }
      return c.json(
        await sessions.signInWithIdToken({
          provider,
          idToken: body.id_token,
          accessToken: body.access_token,
          nonce: body.nonce,
        }),
      );
    }

    throw errors.unsupportedGrantType(`unsupported grant type: ${grantType ?? ""}`);
  };
}
