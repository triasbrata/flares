import { errors } from "../errors";
import type { OneTimeTokenRow } from "../repositories/one-time-token.repository";
import type { IUserRepository, UserPatch } from "../repositories/user.repository";
import type { IOtpService, OtpType } from "./otp.service";
import type { GotrueSession, ISessionService } from "./session.service";
import type { IUserService } from "./user.service";

export interface VerifyArgs {
  type: OtpType;
  token?: string;
  tokenHash?: string;
  identifier?: string;
  channel?: "email" | "sms";
}

export interface IVerificationService {
  verifyAndStart(args: VerifyArgs): Promise<{ session: GotrueSession; row: OneTimeTokenRow }>;
}

/**
 * Consumes a one-time token and returns the resulting session. Shared by POST
 * and GET /verify, which differ only in how the result is delivered.
 */
export class VerificationService implements IVerificationService {
  constructor(
    private readonly otp: IOtpService,
    private readonly userService: IUserService,
    private readonly sessions: ISessionService,
    private readonly users: IUserRepository,
  ) {}

  async verifyAndStart(
    args: VerifyArgs,
  ): Promise<{ session: GotrueSession; row: OneTimeTokenRow }> {
    const row = await this.otp.consumeOtp(args);

    if (row.channel === "sms") {
      // Confirm the number the code actually reached, and apply a pending
      // phone change only if it is still the one parked on the account.
      const target = await this.userService.loadUser(row.userId);
      const patch: UserPatch = {
        phoneConfirmedAt: new Date(),
        lastSignInAt: new Date(),
        updatedAt: new Date(),
      };

      if (row.type === "phone_change") {
        if (target.phoneChange !== row.identifier) {
          throw errors.forbidden("otp_expired", "Token is invalid or has expired");
        }
        const taken = await this.users.findByPhone(row.identifier);
        if (taken && taken.id !== row.userId) {
          throw errors.unprocessable("phone_exists", "User already registered");
        }
        patch.phone = row.identifier;
        patch.phoneChange = null;
      }

      await this.users.update(row.userId, patch);
      const sessionToken = await this.sessions.startSession(row.userId);
      return { session: await this.sessions.issueSession(sessionToken), row };
    }

    if (row.type === "email_change") {
      const target = await this.userService.loadUser(row.userId);
      // Only apply the address that is still parked on the account; a stale
      // token must not resurrect an address the user has since changed again.
      if (target.emailChange && target.emailChange === row.identifier) {
        const taken = await this.users.findByEmail(row.identifier);
        if (taken && taken.id !== row.userId) {
          throw errors.unprocessable(
            "email_exists",
            "A user with this email address already exists",
          );
        }
        await this.users.update(row.userId, {
          email: row.identifier,
          emailChange: null,
          emailVerified: true,
          emailConfirmedAt: new Date(),
          updatedAt: new Date(),
        });
      }
    }

    // Verifying a link proves control of the address, so confirm it here
    // rather than relying on the instance-wide autoconfirm setting.
    if (row.type !== "recovery" && row.type !== "email_change") {
      await this.users.update(row.userId, {
        emailVerified: true,
        emailConfirmedAt: new Date(),
        updatedAt: new Date(),
      });
    }
    await this.users.update(row.userId, { lastSignInAt: new Date() });

    const sessionToken = await this.sessions.startSession(row.userId);
    return { session: await this.sessions.issueSession(sessionToken), row };
  }
}
