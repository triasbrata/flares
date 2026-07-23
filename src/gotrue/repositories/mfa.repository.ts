import { and, eq, isNull } from "drizzle-orm";

import type { Db } from "../../auth";
import { mfaChallenge, mfaFactor } from "../../db/schema";

export type MfaFactorRow = typeof mfaFactor.$inferSelect;
export type MfaFactorInsert = typeof mfaFactor.$inferInsert;
export type MfaChallengeRow = typeof mfaChallenge.$inferSelect;
export type MfaChallengeInsert = typeof mfaChallenge.$inferInsert;

export interface IMfaRepository {
  listFactors(userId: string): Promise<MfaFactorRow[]>;
  findFactor(factorId: string): Promise<MfaFactorRow | undefined>;
  insertFactor(values: MfaFactorInsert): Promise<void>;
  markFactorVerified(factorId: string): Promise<void>;
  deleteFactor(factorId: string): Promise<void>;
  insertChallenge(values: MfaChallengeInsert): Promise<void>;
  findChallenge(id: string): Promise<MfaChallengeRow | undefined>;
  claimChallenge(id: string): Promise<boolean>;
}

/** All direct reads/writes on the `mfa_factor` and `mfa_challenge` tables. */
export class MfaRepository implements IMfaRepository {
  constructor(private readonly db: Db) {}

  listFactors(userId: string): Promise<MfaFactorRow[]> {
    return this.db.query.mfaFactor.findMany({ where: eq(mfaFactor.userId, userId) });
  }

  findFactor(factorId: string): Promise<MfaFactorRow | undefined> {
    return this.db.query.mfaFactor.findFirst({ where: eq(mfaFactor.id, factorId) });
  }

  async insertFactor(values: MfaFactorInsert): Promise<void> {
    await this.db.insert(mfaFactor).values(values);
  }

  async markFactorVerified(factorId: string): Promise<void> {
    await this.db
      .update(mfaFactor)
      .set({ status: "verified", updatedAt: new Date() })
      .where(eq(mfaFactor.id, factorId));
  }

  async deleteFactor(factorId: string): Promise<void> {
    await this.db.delete(mfaFactor).where(eq(mfaFactor.id, factorId));
  }

  async insertChallenge(values: MfaChallengeInsert): Promise<void> {
    await this.db.insert(mfaChallenge).values(values);
  }

  findChallenge(id: string): Promise<MfaChallengeRow | undefined> {
    return this.db.query.mfaChallenge.findFirst({ where: eq(mfaChallenge.id, id) });
  }

  /**
   * Claims one challenge, conditional on it still being unverified, so one
   * challenge can satisfy at most one verification.
   */
  async claimChallenge(id: string): Promise<boolean> {
    const claimed = await this.db
      .update(mfaChallenge)
      .set({ verifiedAt: new Date() })
      .where(and(eq(mfaChallenge.id, id), isNull(mfaChallenge.verifiedAt)))
      .returning({ id: mfaChallenge.id });
    return claimed.length > 0;
  }
}
