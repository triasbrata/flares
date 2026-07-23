import type { GotrueContainer, GotrueContext } from "../container";
import { errors, GotrueError } from "../errors";
import { resolveRedirect } from "../redirect";
import { isOtpType } from "../services/otp.service";
import { clientIp, readJson } from "./http";

/** POST /verify and GET /verify (the emailed-link target). */
export class VerifyHandler {
  constructor(private readonly ctn: GotrueContainer) {}

  /** POST /verify — exchanges a code or token hash for a session. */
  post = async (c: GotrueContext) => {
    const { verification, rateLimit } = this.ctn;
    const body = await readJson<{
      type?: string;
      token?: string;
      token_hash?: string;
      email?: string;
      phone?: string;
    }>(c);

    if (!isOtpType(body.type)) {
      throw errors.unprocessable("validation_failed", "Invalid type");
    }

    // A typed 6-digit code is guessable, so cap attempts. The token_hash path
    // carries a long secret and needs no throttle, but limiting uniformly keeps
    // the branch simple and costs a legitimate caller nothing.
    await rateLimit.limitVerify("otp", body.email || body.phone || clientIp(c), clientIp(c));

    const usesPhone = Boolean(body.phone) || body.type === "sms" || body.type === "phone_change";
    const { session } = await verification.verifyAndStart({
      type: body.type,
      token: body.token,
      tokenHash: body.token_hash,
      identifier: usesPhone ? body.phone : body.email,
      channel: usesPhone ? "sms" : "email",
    });
    return c.json(session);
  };

  /**
   * GET /verify — the target of the emailed link.
   *
   * Tokens are returned in the URL fragment, matching GoTrue's implicit flow:
   * fragments are not sent to the server, so the redirect target's host never
   * sees them in its logs.
   */
  get = async (c: GotrueContext) => {
    const { verification, rateLimit, cfg } = this.ctn;
    const type = c.req.query("type");
    const token = c.req.query("token");
    if (!isOtpType(type)) {
      throw errors.unprocessable("validation_failed", "Invalid type");
    }
    if (!token) {
      throw errors.unprocessable("validation_failed", "A token is required");
    }

    // The emailed link carries a long token_hash, but throttle by IP anyway so
    // the endpoint cannot be used as an oracle at volume.
    await rateLimit.limitVerify("otp", clientIp(c), clientIp(c));

    const redirectTo = resolveRedirect(cfg, c.req.query("redirect_to"));

    try {
      // The emailed link carries the hash itself, not the typed code.
      const { session } = await verification.verifyAndStart({ type, tokenHash: token });
      const fragment = new URLSearchParams({
        access_token: session.access_token,
        expires_in: String(session.expires_in),
        expires_at: String(session.expires_at),
        refresh_token: session.refresh_token,
        token_type: "bearer",
        type,
      });
      return c.redirect(`${redirectTo}#${fragment.toString()}`, 302);
    } catch (err) {
      const mapped = err instanceof GotrueError ? err : errors.internal("Verification failed");
      const fragment = new URLSearchParams({
        error: mapped.errorCode,
        error_code: mapped.errorCode,
        error_description: mapped.message,
      });
      return c.redirect(`${redirectTo}#${fragment.toString()}`, 302);
    }
  };
}
