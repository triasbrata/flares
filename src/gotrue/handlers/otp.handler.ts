import { isValidPhone, normalizePhone } from "../../lib/sms";
import type { GotrueContainer, GotrueContext } from "../container";
import { errors } from "../errors";
import { resolveRedirect } from "../redirect";
import { isOtpType, type OtpType } from "../services/otp.service";
import { clientIp, readJson } from "./http";

/** POST /otp, POST /recover, POST /resend. */
export class OtpHandler {
  constructor(private readonly ctn: GotrueContainer) {}

  /**
   * POST /otp — magic link / email OTP.
   *
   * Always answers 200 with an empty body, whether or not the address exists,
   * so the endpoint cannot be used to enumerate registered users.
   */
  request = async (c: GotrueContext) => {
    const { users, otp, rateLimit, cfg } = this.ctn;
    const body = await readJson<{
      email?: string;
      phone?: string;
      create_user?: boolean;
      data?: Record<string, unknown>;
      redirect_to?: string;
    }>(c);

    if (body.phone) {
      if (cfg.ENABLE_PHONE !== "true") {
        throw errors.unprocessable("phone_provider_disabled", "Phone sign-ins are not enabled");
      }
      if (!isValidPhone(body.phone)) {
        throw errors.unprocessable("validation_failed", "Invalid phone number format");
      }

      const phone = normalizePhone(body.phone);
      await rateLimit.limitSmsSend(phone, clientIp(c));

      const known = await users.findByPhone(phone);
      if (!known && body.create_user === false) return c.json({});
      if (!known && cfg.DISABLE_SIGNUP === "true") return c.json({});

      const target = known ?? (await users.createPhoneUser({ phone }));
      if (body.data) await users.mergeUserMetadata(target.id, body.data);

      await otp.issueOtp({
        userId: target.id,
        identifier: phone,
        type: known ? "sms" : "signup",
        channel: "sms",
      });
      // GoTrue answers phone OTP requests with a message id rather than {}.
      return c.json({ message_id: crypto.randomUUID() });
    }

    if (!body.email) {
      throw errors.unprocessable("validation_failed", "An email address is required");
    }

    const email = body.email.toLowerCase();
    await rateLimit.limitEmailSend(email, clientIp(c));

    const existing = await users.findByEmail(email);
    const shouldCreate = body.create_user !== false;

    if (!existing && !shouldCreate) return c.json({});
    if (cfg.DISABLE_SIGNUP === "true" && !existing) return c.json({});

    let userId: string;
    let type: OtpType;
    if (existing) {
      userId = existing.id;
      type = "magiclink";
    } else {
      const created = await users.createPasswordlessUser(email);
      userId = created.id;
      type = "signup";
    }

    if (body.data) await users.mergeUserMetadata(userId, body.data);

    await otp.issueOtp({
      userId,
      identifier: email,
      type,
      redirectTo: resolveRedirect(cfg, body.redirect_to),
    });
    return c.json({});
  };

  /** POST /recover — password reset email. Empty 200 regardless, as above. */
  recover = async (c: GotrueContext) => {
    const { users, otp, rateLimit, cfg } = this.ctn;
    const body = await readJson<{ email?: string; redirect_to?: string }>(c);
    if (!body.email) {
      throw errors.unprocessable("validation_failed", "An email address is required");
    }

    await rateLimit.limitEmailSend(body.email, clientIp(c));

    const existing = await users.findByEmail(body.email);
    if (existing) {
      await otp.issueOtp({
        userId: existing.id,
        identifier: body.email,
        type: "recovery",
        redirectTo: resolveRedirect(cfg, body.redirect_to),
      });
    }
    return c.json({});
  };

  /** POST /resend — reissues a token of the requested type. */
  resend = async (c: GotrueContext) => {
    const { users, otp, rateLimit, cfg } = this.ctn;
    const body = await readJson<{ email?: string; type?: string; redirect_to?: string }>(c);
    if (!body.email) {
      throw errors.unprocessable("validation_failed", "An email address is required");
    }
    if (!isOtpType(body.type)) {
      throw errors.unprocessable("validation_failed", "Invalid type");
    }

    await rateLimit.limitEmailSend(body.email, clientIp(c));

    const existing = await users.findByEmail(body.email);
    if (existing) {
      await otp.issueOtp({
        userId: existing.id,
        identifier: body.email,
        type: body.type,
        redirectTo: resolveRedirect(cfg, body.redirect_to),
      });
    }
    return c.json({});
  };
}
