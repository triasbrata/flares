import { and, eq } from "drizzle-orm";

import type { Db } from "../../auth";
import { refreshToken } from "../../db/schema";

export type RefreshTokenRow = typeof refreshToken.$inferSelect;
export type RefreshTokenInsert = typeof refreshToken.$inferInsert;

export interface IRefreshTokenRepository {
  insert(values: RefreshTokenInsert): Promise<void>;
  findByToken(token: string): Promise<RefreshTokenRow | undefined>;
  revokeBySession(sessionId: string): Promise<void>;
  claim(id: string): Promise<boolean>;
}

/** All direct reads/writes on the `refresh_token` table. */
export class RefreshTokenRepository implements IRefreshTokenRepository {
  constructor(private readonly db: Db) {}

  async insert(values: RefreshTokenInsert): Promise<void> {
    await this.db.insert(refreshToken).values(values);
  }

  findByToken(token: string): Promise<RefreshTokenRow | undefined> {
    return this.db.query.refreshToken.findFirst({ where: eq(refreshToken.token, token) });
  }

  async revokeBySession(sessionId: string): Promise<void> {
    await this.db
      .update(refreshToken)
      .set({ revoked: true, updatedAt: new Date() })
      .where(eq(refreshToken.sessionId, sessionId));
  }

  /**
   * Marks one token revoked, conditional on it still being live. Returns false
   * when another concurrent request rotated it first — the caller treats that
   * as a replay.
   */
  async claim(id: string): Promise<boolean> {
    const rotated = await this.db
      .update(refreshToken)
      .set({ revoked: true, updatedAt: new Date() })
      .where(and(eq(refreshToken.id, id), eq(refreshToken.revoked, false)))
      .returning({ id: refreshToken.id });
    return rotated.length > 0;
  }
}
