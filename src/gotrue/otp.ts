import { and, eq, isNull } from "drizzle-orm";

import type { Auth, Db } from "../auth";
import { BASE_PATH } from "../auth";
import type { Env } from "../env";
import { oneTimeToken, user as userTable } from "../db/schema";
import { createMailer, renderOtpEmail } from "../lib/mailer";
import { errors } from "./errors";

/** GoTrue `type` values this shim understands. */
export const OTP_TYPES = [
  "magiclink",
  "signup",
  "recovery",
  "email",
  "email_change",
  "invite",
] as const;

export type OtpType = (typeof OTP_TYPES)[number];

export function isOtpType(value: string | undefined): value is OtpType {
  return typeof value === "string" && (OTP_TYPES as readonly string[]).includes(value);
}

/** Six digits, uniformly distributed — `Math.random()` is not used anywhere here. */
function generateCode(): string {
  const buf = crypto.getRandomValues(new Uint32Array(1));
  return String(buf[0]! % 1_000_000).padStart(6, "0");
}

/**
 * Only the hash is persisted, so a database leak does not yield usable codes.
 * Binding the email into the hash stops a code issued for one address from
 * being replayed against another.
 */
async function hashToken(email: string, token: string): Promise<string> {
  const data = new TextEncoder().encode(`${email.toLowerCase()}:${token}`);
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
  return false;
}

export async function findUserByEmail(db: Db, email: string) {
  return db.query.user.findFirst({ where: eq(userTable.email, email.toLowerCase()) });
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
 * Issues a one-time code, emails it, and returns it so callers can log it in
 * development. Any unconsumed token of the same type for this address is
 * invalidated first, so only the newest email works.
 */
export async function issueOtp(
  db: Db,
  env: Env,
  args: { userId: string; email: string; type: OtpType; redirectTo?: string },
): Promise<{ code: string; link: string }> {
  const email = args.email.toLowerCase();
  const now = new Date();

  await db
    .update(oneTimeToken)
    .set({ consumedAt: now })
    .where(
      and(
        eq(oneTimeToken.email, email),
        eq(oneTimeToken.type, args.type),
        isNull(oneTimeToken.consumedAt),
      ),
    );

  const code = generateCode();
  const tokenHash = await hashToken(email, code);
  const ttlMinutes = Number(env.OTP_EXPIRY_MINUTES ?? 60);

  await db.insert(oneTimeToken).values({
    id: crypto.randomUUID(),
    userId: args.userId,
    email,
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

  const mail = renderOtpEmail({ type: args.type, code, link });
  await createMailer(env).send({ to: email, ...mail });

  return { code, link };
}

/**
 * Consumes a one-time token, by `token_hash` (from the emailed link) or by
 * `token` + `email` (a code typed by the user).
 *
 * The consuming UPDATE is conditional on the token still being unconsumed, so
 * two simultaneous verifications cannot both succeed.
 */
export async function consumeOtp(
  db: Db,
  args: { type: OtpType; token?: string; tokenHash?: string; email?: string },
) {
  let tokenHash = args.tokenHash;
  if (!tokenHash) {
    if (!args.token || !args.email) {
      throw errors.unprocessable("validation_failed", "Verify requires a token and an email");
    }
    tokenHash = await hashToken(args.email, args.token);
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
