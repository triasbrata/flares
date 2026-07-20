import { and, eq, isNull } from "drizzle-orm";

import type { Db } from "../auth";
import type { Env } from "../env";
import { mfaChallenge, mfaFactor } from "../db/schema";
import { generateSecret, totpUri, verifyTotp } from "../lib/totp";
import { errors } from "./errors";

/** How long a challenge stays open. GoTrue uses five minutes. */
const CHALLENGE_TTL_MS = 5 * 60_000;

export interface GotrueFactor {
  id: string;
  friendly_name: string | null;
  factor_type: string;
  status: string;
  created_at: string;
  updated_at: string;
}

export function toGotrueFactor(row: typeof mfaFactor.$inferSelect): GotrueFactor {
  return {
    id: row.id,
    friendly_name: row.friendlyName,
    factor_type: row.factorType,
    status: row.status,
    created_at: new Date(row.createdAt).toISOString(),
    updated_at: new Date(row.updatedAt).toISOString(),
  };
}

export async function listFactors(db: Db, userId: string) {
  return db.query.mfaFactor.findMany({ where: eq(mfaFactor.userId, userId) });
}

/**
 * Enrols a TOTP factor. The secret is returned exactly once, here — after
 * this it is only ever compared against, never handed back.
 */
export async function enrollTotp(
  db: Db,
  env: Env,
  args: { userId: string; friendlyName?: string; accountLabel: string },
) {
  const existing = await listFactors(db, args.userId);
  if (args.friendlyName && existing.some((f) => f.friendlyName === args.friendlyName)) {
    throw errors.unprocessable(
      "mfa_factor_name_conflict",
      "A factor with this friendly name already exists",
    );
  }

  const secret = generateSecret();
  const now = new Date();
  const id = crypto.randomUUID();

  await db.insert(mfaFactor).values({
    id,
    userId: args.userId,
    friendlyName: args.friendlyName ?? null,
    factorType: "totp",
    status: "unverified",
    secret,
    createdAt: now,
    updatedAt: now,
  });

  const issuer = new URL(env.GOTRUE_URL).hostname;
  const uri = totpUri({ secret, label: args.accountLabel, issuer });

  return {
    id,
    type: "totp",
    friendly_name: args.friendlyName ?? null,
    totp: {
      // GoTrue returns an SVG here. Rendering one would mean pulling in a QR
      // encoder; clients that need a code can build it from `uri`.
      qr_code: "",
      secret,
      uri,
    },
  };
}

export async function loadFactor(db: Db, userId: string, factorId: string) {
  const row = await db.query.mfaFactor.findFirst({ where: eq(mfaFactor.id, factorId) });
  // Not-found and belongs-to-someone-else answer identically, so factor ids
  // cannot be probed across accounts.
  if (!row || row.userId !== userId) {
    throw errors.notFound("mfa_factor_not_found", "MFA factor not found");
  }
  return row;
}

export async function createChallenge(db: Db, factorId: string) {
  const now = new Date();
  const id = crypto.randomUUID();
  const expiresAt = new Date(now.getTime() + CHALLENGE_TTL_MS);

  await db.insert(mfaChallenge).values({
    id,
    factorId,
    expiresAt,
    verifiedAt: null,
    createdAt: now,
  });

  return { id, expires_at: Math.floor(expiresAt.getTime() / 1000) };
}

/**
 * Checks a code against an open challenge.
 *
 * The challenge is claimed with a conditional UPDATE before the code is
 * accepted, so one challenge can satisfy at most one verification.
 */
export async function verifyChallenge(
  db: Db,
  args: { factor: typeof mfaFactor.$inferSelect; challengeId: string; code: string },
): Promise<void> {
  const invalid = () => errors.forbidden("mfa_verification_failed", "Invalid TOTP code entered");

  const challenge = await db.query.mfaChallenge.findFirst({
    where: eq(mfaChallenge.id, args.challengeId),
  });
  if (!challenge) throw invalid();
  if (challenge.factorId !== args.factor.id) throw invalid();
  if (challenge.verifiedAt) throw invalid();
  if (new Date(challenge.expiresAt).getTime() <= Date.now()) {
    throw errors.forbidden("mfa_challenge_expired", "MFA challenge has expired");
  }

  const ok = await verifyTotp(args.factor.secret, args.code);
  if (!ok) throw invalid();

  const claimed = await db
    .update(mfaChallenge)
    .set({ verifiedAt: new Date() })
    .where(and(eq(mfaChallenge.id, challenge.id), isNull(mfaChallenge.verifiedAt)))
    .returning({ id: mfaChallenge.id });
  if (claimed.length === 0) throw invalid();

  if (args.factor.status !== "verified") {
    await db
      .update(mfaFactor)
      .set({ status: "verified", updatedAt: new Date() })
      .where(eq(mfaFactor.id, args.factor.id));
  }
}

export async function deleteFactor(db: Db, factorId: string): Promise<void> {
  await db.delete(mfaFactor).where(eq(mfaFactor.id, factorId));
}
