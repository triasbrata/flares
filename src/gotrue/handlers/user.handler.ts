import { requireClaims } from "../../lib/jwt";
import { isValidPhone, normalizePhone } from "../../lib/sms";
import type { GotrueContainer, GotrueContext } from "../container";
import { errors } from "../errors";
import { publicEmail } from "../user";
import { clientIp, readJson } from "./http";

/** GET /user, PUT /user, GET /reauthenticate. */
export class UserHandler {
  constructor(private readonly ctn: GotrueContainer) {}

  /** GET /user — returns the caller's profile. */
  get = async (c: GotrueContext) => {
    const claims = await requireClaims(this.ctn.auth, c.req.header("authorization"));
    return c.json(await this.ctn.users.userResponse(claims.sub));
  };

  /** PUT /user — updates email, password, or `user_metadata`. */
  update = async (c: GotrueContext) => {
    const { users, otp, rateLimit, auth, cfg } = this.ctn;
    const claims = await requireClaims(auth, c.req.header("authorization"));
    const body = await readJson<{
      email?: string;
      phone?: string;
      password?: string;
      nonce?: string;
      data?: Record<string, unknown>;
    }>(c);

    const current = await users.loadUser(claims.sub);

    if (body.password) {
      await users.requireReauthentication(claims, current, body.nonce);
      await users.setPassword(claims.sub, body.password);
    }

    if (body.email && body.email.toLowerCase() !== current.email.toLowerCase()) {
      const nextEmail = body.email.toLowerCase();

      const taken = await users.findByEmail(nextEmail);
      if (taken) {
        throw errors.unprocessable("email_exists", "A user with this email address already exists");
      }

      await rateLimit.limitEmailChange(claims.sub);
      await users.parkEmailChange(claims.sub, nextEmail);
      await otp.issueOtp({ userId: claims.sub, identifier: nextEmail, type: "email_change" });
    }

    if (body.phone && normalizePhone(body.phone) !== (current.phone ?? "")) {
      if (cfg.ENABLE_PHONE !== "true") {
        throw errors.unprocessable("phone_provider_disabled", "Phone sign-ins are not enabled");
      }
      if (!isValidPhone(body.phone)) {
        throw errors.unprocessable("validation_failed", "Invalid phone number format");
      }

      const nextPhone = normalizePhone(body.phone);
      const taken = await users.findByPhone(nextPhone);
      if (taken) {
        throw errors.unprocessable("phone_exists", "User already registered");
      }

      await rateLimit.limitSmsSend(nextPhone, clientIp(c));
      await users.parkPhoneChange(claims.sub, nextPhone);
      await otp.issueOtp({
        userId: claims.sub,
        identifier: nextPhone,
        type: "phone_change",
        channel: "sms",
      });
    }

    if (body.data) await users.mergeUserMetadata(claims.sub, body.data);

    return c.json(await users.userResponse(claims.sub));
  };

  /**
   * GET /reauthenticate — sends a nonce to the user's email (or phone for
   * phone-only accounts). `updateUser({password, nonce})` presents it back
   * through PUT /user when secure password change is enabled.
   */
  reauthenticate = async (c: GotrueContext) => {
    const { users, otp, rateLimit, auth } = this.ctn;
    const claims = await requireClaims(auth, c.req.header("authorization"));
    const current = await users.loadUser(claims.sub);

    const email = publicEmail(current);
    const phone = current.phone ?? "";

    if (!email && !phone) {
      throw errors.badRequest(
        "validation_failed",
        "Reauthentication requires the user to have an email or a phone number",
      );
    }

    if (email) {
      if (!current.emailConfirmedAt) {
        throw errors.unprocessable("email_not_confirmed", "Please verify your email first.");
      }
      await rateLimit.limitEmailSend(email, clientIp(c));
      await otp.issueOtp({ userId: current.id, identifier: email, type: "reauthentication" });
      return c.json({});
    }

    if (!current.phoneConfirmedAt) {
      throw errors.unprocessable("phone_not_confirmed", "Please verify your phone first.");
    }
    await rateLimit.limitSmsSend(phone, clientIp(c));
    await otp.issueOtp({
      userId: current.id,
      identifier: phone,
      type: "reauthentication",
      channel: "sms",
    });
    // Phone delivery reports a message id, like the other SMS-sending endpoints.
    return c.json({ message_id: crypto.randomUUID() });
  };
}
