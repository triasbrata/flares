import { BASE_PATH } from "../../auth";
import type { Env } from "../../env";
import type { Mailer } from "../../lib/mailer";
import { renderOtpEmail } from "../../lib/mailer";
import type { Sms } from "../../lib/sms";
import { normalizePhone, renderSmsBody } from "../../lib/sms";
import { errors } from "../errors";
import type {
  IOneTimeTokenRepository,
  OneTimeTokenRow,
} from "../repositories/one-time-token.repository";

/** GoTrue `type` values this shim understands. */
export const OTP_TYPES = [
  "magiclink",
  "signup",
  "recovery",
  "email",
  "email_change",
  "sms",
  "phone_change",
  "invite",
] as const;

/**
 * `reauthentication` is issued and consumed like any other one-time token but
 * is deliberately NOT in OTP_TYPES: GoTrue never accepts it at /verify or
 * /resend — the nonce is only redeemable through `PUT /user`.
 */
export type OtpType = (typeof OTP_TYPES)[number] | "reauthentication";

export function isOtpType(value: string | undefined): value is OtpType {
  return typeof value === "string" && (OTP_TYPES as readonly string[]).includes(value);
}

export type Channel = "email" | "sms";

/** Email addresses compare case-insensitively; phone numbers compare in E.164. */
export function normalizeIdentifier(identifier: string, channel: Channel): string {
  return channel === "sms" ? normalizePhone(identifier) : identifier.toLowerCase();
}

/** Six digits, uniformly distributed — `Math.random()` is not used anywhere here. */
function generateCode(): string {
  const buf = crypto.getRandomValues(new Uint32Array(1));
  return String(buf[0]! % 1_000_000).padStart(6, "0");
}

/**
 * Only the hash is persisted, so a database leak does not yield usable codes.
 * Binding the identifier into the hash stops a code issued for one address or
 * number from being replayed against another.
 */
async function hashToken(identifier: string, token: string): Promise<string> {
  const data = new TextEncoder().encode(`${identifier}:${token}`);
  const digest = await crypto.subtle.digest("SHA-256", data);
  return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

/** Constant-time comparison, so verification does not leak a prefix match. */
function timingSafeEqual(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

/**
 * `signInWithOtp` issues `signup` for a new address and `magiclink` for a known
 * one, but the caller cannot know which it got — Supabase clients pass
 * `type: "email"` for both. Accept that as covering either.
 */
function typeMatches(requested: OtpType, stored: string): boolean {
  if (requested === stored) return true;
  if (requested === "email") return stored === "magiclink" || stored === "signup";
  // A phone signup issues "signup" too, and clients verify it as "sms".
  if (requested === "sms") return stored === "signup";
  return false;
}

export interface IssueOtpArgs {
  userId: string;
  identifier: string;
  type: OtpType;
  channel?: Channel;
  redirectTo?: string;
}

export interface ConsumeOtpArgs {
  type: OtpType;
  token?: string;
  tokenHash?: string;
  identifier?: string;
  channel?: Channel;
}

export interface IOtpService {
  issueOtp(args: IssueOtpArgs): Promise<{ code: string; link: string }>;
  consumeOtp(args: ConsumeOtpArgs): Promise<OneTimeTokenRow>;
}

/** One-time token issue/consume, plus delivery over email or SMS. */
export class OtpService implements IOtpService {
  constructor(
    private readonly cfg: Env,
    private readonly tokens: IOneTimeTokenRepository,
    private readonly mailer: () => Mailer,
    private readonly sms: () => Sms,
  ) {}

  /**
   * Issues a one-time code and delivers it over the requested channel. Any
   * unconsumed token of the same type for this identifier is invalidated
   * first, so only the newest message works.
   */
  async issueOtp(args: IssueOtpArgs): Promise<{ code: string; link: string }> {
    const channel: Channel = args.channel ?? "email";
    const identifier = normalizeIdentifier(args.identifier, channel);
    const now = new Date();

    await this.tokens.invalidateActive(identifier, args.type);

    const code = generateCode();
    const tokenHash = await hashToken(identifier, code);
    const ttlMinutes = Number(this.cfg.OTP_EXPIRY_MINUTES ?? 60);

    await this.tokens.insert({
      id: crypto.randomUUID(),
      userId: args.userId,
      identifier,
      channel,
      tokenHash,
      type: args.type,
      redirectTo: args.redirectTo ?? null,
      expiresAt: new Date(now.getTime() + ttlMinutes * 60_000),
      consumedAt: null,
      createdAt: now,
    });

    const redirectTo = args.redirectTo ?? this.cfg.SITE_URL ?? this.cfg.GOTRUE_URL;
    const link =
      `${this.cfg.GOTRUE_URL}${BASE_PATH}/verify` +
      `?token=${tokenHash}&type=${args.type}&redirect_to=${encodeURIComponent(redirectTo)}`;

    if (channel === "sms") {
      // No link: an SMS has nowhere useful to send a browser, and GoTrue sends
      // only the code.
      await this.sms().send({ to: identifier, body: renderSmsBody(code) });
    } else {
      const mail = renderOtpEmail({ type: args.type, code, link });
      await this.mailer().send({ to: identifier, ...mail });
    }

    return { code, link };
  }

  /**
   * Consumes a one-time token, by `token_hash` (from the emailed link) or by
   * `token` + identifier (a code typed by the user).
   */
  async consumeOtp(args: ConsumeOtpArgs): Promise<OneTimeTokenRow> {
    let tokenHash = args.tokenHash;
    if (!tokenHash) {
      if (!args.token || !args.identifier) {
        throw errors.unprocessable(
          "validation_failed",
          "Verify requires a token and an email or phone",
        );
      }
      tokenHash = await hashToken(
        normalizeIdentifier(args.identifier, args.channel ?? "email"),
        args.token,
      );
    }

    const row = await this.tokens.findByHash(tokenHash);

    // Same response whether the token is unknown, expired, spent, or of the
    // wrong type — none of that should be probeable.
    const invalid = () =>
      errors.forbidden("otp_expired", "Email link is invalid or has expired");

    if (!row) throw invalid();
    if (!timingSafeEqual(row.tokenHash, tokenHash)) throw invalid();
    if (!typeMatches(args.type, row.type)) throw invalid();
    if (row.consumedAt) throw invalid();
    if (new Date(row.expiresAt).getTime() <= Date.now()) throw invalid();

    if (!(await this.tokens.claim(row.id))) throw invalid();

    return row;
  }
}
