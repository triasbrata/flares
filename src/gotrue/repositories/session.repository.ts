import { eq } from "drizzle-orm";

import type { Db } from "../../auth";
import { session as sessionTable } from "../../db/schema";

export type SessionRow = typeof sessionTable.$inferSelect;

export interface ISessionRepository {
  findById(id: string): Promise<SessionRow | undefined>;
  findByToken(token: string): Promise<SessionRow | undefined>;
  listByUser(userId: string): Promise<SessionRow[]>;
  setAal(id: string, aal: string): Promise<void>;
  delete(id: string): Promise<void>;
}

/** All direct reads/writes on the `session` table. */
export class SessionRepository implements ISessionRepository {
  constructor(private readonly db: Db) {}

  findById(id: string): Promise<SessionRow | undefined> {
    return this.db.query.session.findFirst({ where: eq(sessionTable.id, id) });
  }

  findByToken(token: string): Promise<SessionRow | undefined> {
    return this.db.query.session.findFirst({ where: eq(sessionTable.token, token) });
  }

  listByUser(userId: string): Promise<SessionRow[]> {
    return this.db.query.session.findMany({ where: eq(sessionTable.userId, userId) });
  }

  async setAal(id: string, aal: string): Promise<void> {
    await this.db
      .update(sessionTable)
      .set({ aal, updatedAt: new Date() })
      .where(eq(sessionTable.id, id));
  }

  async delete(id: string): Promise<void> {
    await this.db.delete(sessionTable).where(eq(sessionTable.id, id));
  }
}
