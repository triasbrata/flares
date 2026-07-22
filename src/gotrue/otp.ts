import { and, eq, isNull } from "drizzle-orm";

import type { Auth, Db } from "../auth";
import { BASE_PATH } from "../auth";
import type { Env } from "../env";
import { oneTimeToken, user as userTable } from "../db/schema";
import { createMailer, renderOtpEmail } from "../lib/mailer";
import { createSms, normalizePhone, renderSmsBody } from "../lib/sms";
import { errors } from "./errors";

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

/** Six digits, uniformly distributed — `Math.random()` is not used anywhere here. */
function generateCode(): string {
  const buf = crypto.getRandomValues(new Uint32Array(1));
  return String(buf[0]! % 1_000_000).padStart(6, "0");
}

export type Channel = "email" | "sms";

/** Email addresses compare case-insensitively; phone numbers compare in E.164. */
export function normalizeIdentifier(identifier: string, channel: Channel): string {
  return channel === "sms" ? normalizePhone(identifier) : identifier.toLowerCase();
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

export async function findUserByEmail(db: Db, email: string) {
  return db.query.user.findFirst({ where: eq(userTable.email, email.toLowerCase()) });
}

/**
 * better-auth requires a unique, non-null email on every user, but a
 * phone-only account has none. A synthetic address under this reserved domain
 * stands in; `toGotrueUser` blanks it so it never reaches a client.
 */
export const PHONE_EMAIL_DOMAIN = "phone.flares.local";

export function syntheticPhoneEmail(phone: string): string {
  return `${normalizePhone(phone).replace("+", "")}@${PHONE_EMAIL_DOMAIN}`;
}

export async function findUserByPhone(db: Db, phone: string) {
  return db.query.user.findFirst({ where: eq(userTable.phone, normalizePhone(phone)) });
}

/** Creates a phone-only user, with or without a password. */
export async function createPhoneUser(
  auth: Auth,
  db: Db,
  args: { phone: string; password?: string },
) {
  const phone = normalizePhone(args.phone);
  const ctx = await auth.$context;
  const created = await ctx.internalAdapter.createUser({
    email: syntheticPhoneEmail(phone),
    name: "",
    emailVerified: false,
  });

  await db
    .update(userTable)
    .set({
      phone,
      appMetadata: JSON.stringify({ provider: "phone", providers: ["phone"] }),
      updatedAt: new Date(),
    })
    .where(eq(userTable.id, created.id));

  if (args.password) {
    await ctx.internalAdapter.linkAccount({
      userId: created.id,
      providerId: "credential",
      accountId: created.id,
      password: await ctx.password.hash(args.password),
    });
  }

  return created;
}

/**
 * Creates a passwordless user. `signInWithOtp` on an unknown address does this
 * unless the caller passed `create_user: false`.
 */
export async function createPasswordlessUser(auth: Auth, db: Db, email: string) {
  const ctx = await auth.$context;
  const created = await ctx.internalAdapter.createUser({
    email: email.toLowerCase(),
    name: "",
    emailVerified: false,
  });
  await db
    .update(userTable)
    .set({
      appMetadata: JSON.stringify({ provider: "email", providers: ["email"] }),
      updatedAt: new Date(),
    })
    .where(eq(userTable.id, created.id));
  return created;
}

/**
 * Issues a one-time code and delivers it over the requested channel. Any
 * unconsumed token of the same type for this identifier is invalidated first,
 * so only the newest message works.
 */
export async function issueOtp(
  db: Db,
  env: Env,
  args: {
    userId: string;
    identifier: string;
    type: OtpType;
    channel?: Channel;
    redirectTo?: string;
  },
): Promise<{ code: string; link: string }> {
  const channel: Channel = args.channel ?? "email";
  const identifier = normalizeIdentifier(args.identifier, channel);
  const now = new Date();

  await db
    .update(oneTimeToken)
    .set({ consumedAt: now })
    .where(
      and(
        eq(oneTimeToken.identifier, identifier),
        eq(oneTimeToken.type, args.type),
        isNull(oneTimeToken.consumedAt),
      ),
    );

  const code = generateCode();
  const tokenHash = await hashToken(identifier, code);
  const ttlMinutes = Number(env.OTP_EXPIRY_MINUTES ?? 60);

  await db.insert(oneTimeToken).values({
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

  const redirectTo = args.redirectTo ?? env.SITE_URL ?? env.GOTRUE_URL;
  const link =
    `${env.GOTRUE_URL}${BASE_PATH}/verify` +
    `?token=${tokenHash}&type=${args.type}&redirect_to=${encodeURIComponent(redirectTo)}`;

  if (channel === "sms") {
    // No link: an SMS has nowhere useful to send a browser, and GoTrue sends
    // only the code.
    await createSms(env).send({ to: identifier, body: renderSmsBody(code) });
  } else {
    const mail = renderOtpEmail({ type: args.type, code, link });
    await createMailer(env).send({ to: identifier, ...mail });
  }

  return { code, link };
}

/**
 * Consumes a one-time token, by `token_hash` (from the emailed link) or by
 * `token` + identifier (a code typed by the user).
 *
 * The consuming UPDATE is conditional on the token still being unconsumed, so
 * two simultaneous verifications cannot both succeed.
 */
export async function consumeOtp(
  db: Db,
  args: {
    type: OtpType;
    token?: string;
    tokenHash?: string;
    identifier?: string;
    channel?: Channel;
  },
) {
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

  const row = await db.query.oneTimeToken.findFirst({
    where: eq(oneTimeToken.tokenHash, tokenHash),
  });

  // Same response whether the token is unknown, expired, spent, or of the
  // wrong type — none of that should be probeable.
  const invalid = () =>
    errors.forbidden("otp_expired", "Email link is invalid or has expired");

  if (!row) throw invalid();
  if (!timingSafeEqual(row.tokenHash, tokenHash)) throw invalid();
  if (!typeMatches(args.type, row.type)) throw invalid();
  if (row.consumedAt) throw invalid();
  if (new Date(row.expiresAt).getTime() <= Date.now()) throw invalid();

  const claimed = await db
    .update(oneTimeToken)
    .set({ consumedAt: new Date() })
    .where(and(eq(oneTimeToken.id, row.id), isNull(oneTimeToken.consumedAt)))
    .returning({ id: oneTimeToken.id });
  if (claimed.length === 0) throw invalid();

  return row;
}
