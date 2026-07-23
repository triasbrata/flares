import type { Db } from "../../auth";
import { enforceRateLimit } from "../../lib/ratelimit";
import { normalizePhone } from "../../lib/sms";

const LIMIT_MESSAGE = "For security purposes, you can only request this after some time.";

/**
 * GoTrue's default is 30 emails per hour. Limiting per address stops one
 * account being mail-bombed; limiting per client address stops one caller
 * spraying many addresses. Both must pass.
 */
const EMAIL_RULE = { windowSeconds: 3600, max: 30 } as const;

/**
 * Credential-verification limit: password sign-in, OTP/token verification and
 * MFA code checks. Bounds online brute force (guessing a password, a 6-digit
 * OTP, or a TOTP code) without blocking a user who simply mistypes a few
 * times. 30/5min matches GoTrue's GOTRUE_RATE_LIMIT_VERIFY default.
 */
const VERIFY_RULE = { windowSeconds: 300, max: 30 } as const;

/** SMS costs money per message, so the ceiling is lower than for email. */
const SMS_RULE = { windowSeconds: 3600, max: 10 } as const;

const EMAIL_CHANGE_RULE = { windowSeconds: 3600, max: 5 } as const;

export interface IRateLimitService {
  limitEmailSend(address: string, clientIp: string): Promise<void>;
  limitVerify(scope: string, identity: string, clientIp: string): Promise<void>;
  limitSmsSend(phone: string, clientIp: string): Promise<void>;
  limitEmailChange(userId: string): Promise<void>;
}

/**
 * GoTrue-surface rate-limit policies. Thin policy layer over the shared
 * D1-backed fixed-window limiter in `src/lib/ratelimit.ts` (which owns the
 * `rate_limit` table and is also used by other surfaces).
 */
export class RateLimitService implements IRateLimitService {
  constructor(private readonly db: Db) {}

  async limitEmailSend(address: string, clientIp: string): Promise<void> {
    await enforceRateLimit(this.db, `email:addr:${address.toLowerCase()}`, EMAIL_RULE, LIMIT_MESSAGE);
    await enforceRateLimit(this.db, `email:ip:${clientIp}`, EMAIL_RULE, LIMIT_MESSAGE);
  }

  /**
   * Throttles a verification attempt on both the target identity and the
   * caller IP, so neither one account nor one source can be hammered. `scope`
   * keeps the counters for different attempt kinds (signin/otp/mfa) from
   * colliding.
   */
  async limitVerify(scope: string, identity: string, clientIp: string): Promise<void> {
    await enforceRateLimit(this.db, `${scope}:id:${identity.toLowerCase()}`, VERIFY_RULE, LIMIT_MESSAGE);
    await enforceRateLimit(this.db, `${scope}:ip:${clientIp}`, VERIFY_RULE, LIMIT_MESSAGE);
  }

  async limitSmsSend(phone: string, clientIp: string): Promise<void> {
    await enforceRateLimit(this.db, `sms:num:${normalizePhone(phone)}`, SMS_RULE, LIMIT_MESSAGE);
    await enforceRateLimit(this.db, `sms:ip:${clientIp}`, SMS_RULE, LIMIT_MESSAGE);
  }

  async limitEmailChange(userId: string): Promise<void> {
    await enforceRateLimit(this.db, `email_change:${userId}`, EMAIL_CHANGE_RULE, LIMIT_MESSAGE);
  }
}
