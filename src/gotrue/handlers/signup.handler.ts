import { isValidPhone, normalizePhone } from "../../lib/sms";
import type { GotrueContainer, GotrueContext } from "../container";
import { errors } from "../errors";
import { clientIp, readJson } from "./http";

/**
 * POST /signup
 *
 * A body without email/phone is how auth-js signals `signInAnonymously()` —
 * there is no dedicated anonymous endpoint; the server infers it.
 */
export class SignupHandler {
  constructor(private readonly ctn: GotrueContainer) {}

  signUp = async (c: GotrueContext) => {
    const { users, sessions, otp, rateLimit, cfg } = this.ctn;
    const body = await readJson<{
      email?: string;
      phone?: string;
      password?: string;
      data?: Record<string, unknown>;
    }>(c);

    if (cfg.DISABLE_SIGNUP === "true") {
      throw errors.unprocessable("signup_disabled", "Signups not allowed for this instance");
    }

    if (!body.email && !body.phone) {
      if (cfg.ENABLE_ANONYMOUS !== "true") {
        throw errors.unprocessable("anonymous_provider_disabled", "Anonymous sign-ins are disabled");
      }
      const sessionToken = await users.signUpAnonymous(body.data ?? {});
      return c.json(await sessions.issueSession(sessionToken));
    }

    if (body.phone) {
      if (cfg.ENABLE_PHONE !== "true") {
        throw errors.unprocessable("phone_provider_disabled", "Phone signups are not enabled");
      }
      if (!isValidPhone(body.phone)) {
        throw errors.unprocessable("validation_failed", "Invalid phone number format");
      }

      const phone = normalizePhone(body.phone);
      const existingPhone = await users.findByPhone(phone);
      if (existingPhone) {
        throw errors.unprocessable("phone_exists", "User already registered");
      }

      await rateLimit.limitSmsSend(phone, clientIp(c));
      const createdPhone = await users.createPhoneUser({ phone, password: body.password });
      if (body.data) await users.mergeUserMetadata(createdPhone.id, body.data);

      // A number is not confirmed until a code sent to it comes back, so the
      // response carries the user but no session.
      await otp.issueOtp({
        userId: createdPhone.id,
        identifier: phone,
        type: "signup",
        channel: "sms",
      });
      return c.json(await users.userResponse(createdPhone.id));
    }

    if (!body.password) {
      throw errors.unprocessable("validation_failed", "Signup requires a valid password");
    }

    const { userId, sessionToken } = await users.signUpEmail({
      email: body.email!,
      password: body.password,
      metadata: body.data ?? {},
    });

    // With email confirmation required, GoTrue answers with the bare user
    // object and no session; auth-js treats `session: null` as "check inbox".
    if (!sessionToken) return c.json(await users.userResponse(userId));
    return c.json(await sessions.issueSession(sessionToken));
  };
}
