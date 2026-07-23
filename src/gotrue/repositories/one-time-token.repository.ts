import { and, eq, isNull } from "drizzle-orm";

import type { Db } from "../../auth";
import { oneTimeToken } from "../../db/schema";

export type OneTimeTokenRow = typeof oneTimeToken.$inferSelect;
export type OneTimeTokenInsert = typeof oneTimeToken.$inferInsert;

export interface IOneTimeTokenRepository {
  insert(values: OneTimeTokenInsert): Promise<void>;
  findByHash(tokenHash: string): Promise<OneTimeTokenRow | undefined>;
  invalidateActive(identifier: string, type: string): Promise<void>;
  claim(id: string): Promise<boolean>;
}

/** All direct reads/writes on the `one_time_token` table. */
export class OneTimeTokenRepository implements IOneTimeTokenRepository {
  constructor(private readonly db: Db) {}

  async insert(values: OneTimeTokenInsert): Promise<void> {
    await this.db.insert(oneTimeToken).values(values);
  }

  findByHash(tokenHash: string): Promise<OneTimeTokenRow | undefined> {
    return this.db.query.oneTimeToken.findFirst({ where: eq(oneTimeToken.tokenHash, tokenHash) });
  }

  /** Consumes every unconsumed token of this type for the identifier, so only the newest message works. */
  async invalidateActive(identifier: string, type: string): Promise<void> {
    await this.db
      .update(oneTimeToken)
      .set({ consumedAt: new Date() })
      .where(
        and(
          eq(oneTimeToken.identifier, identifier),
          eq(oneTimeToken.type, type),
          isNull(oneTimeToken.consumedAt),
        ),
      );
  }

  /**
   * Consumes one token, conditional on it still being unconsumed, so two
   * simultaneous verifications cannot both succeed.
   */
  async claim(id: string): Promise<boolean> {
    const claimed = await this.db
      .update(oneTimeToken)
      .set({ consumedAt: new Date() })
      .where(and(eq(oneTimeToken.id, id), isNull(oneTimeToken.consumedAt)))
      .returning({ id: oneTimeToken.id });
    return claimed.length > 0;
  }
}
