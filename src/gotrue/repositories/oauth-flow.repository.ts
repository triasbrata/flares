import { and, eq, isNull } from "drizzle-orm";

import type { Db } from "../../auth";
import { oauthFlow } from "../../db/schema";

export type OauthFlowRow = typeof oauthFlow.$inferSelect;
export type OauthFlowInsert = typeof oauthFlow.$inferInsert;

export interface IOauthFlowRepository {
  insert(values: OauthFlowInsert): Promise<void>;
  findById(id: string): Promise<OauthFlowRow | undefined>;
  findByAuthCode(authCode: string): Promise<OauthFlowRow | undefined>;
  setAuthCode(id: string, authCode: string, sessionId: string): Promise<void>;
  markConsumed(id: string): Promise<void>;
  claim(id: string): Promise<boolean>;
}

/** All direct reads/writes on the `oauth_flow` table. */
export class OauthFlowRepository implements IOauthFlowRepository {
  constructor(private readonly db: Db) {}

  async insert(values: OauthFlowInsert): Promise<void> {
    await this.db.insert(oauthFlow).values(values);
  }

  findById(id: string): Promise<OauthFlowRow | undefined> {
    return this.db.query.oauthFlow.findFirst({ where: eq(oauthFlow.id, id) });
  }

  findByAuthCode(authCode: string): Promise<OauthFlowRow | undefined> {
    return this.db.query.oauthFlow.findFirst({ where: eq(oauthFlow.authCode, authCode) });
  }

  async setAuthCode(id: string, authCode: string, sessionId: string): Promise<void> {
    await this.db.update(oauthFlow).set({ authCode, sessionId }).where(eq(oauthFlow.id, id));
  }

  async markConsumed(id: string): Promise<void> {
    await this.db
      .update(oauthFlow)
      .set({ consumedAt: new Date() })
      .where(eq(oauthFlow.id, id));
  }

  /**
   * Consumes one flow, conditional on it still being unconsumed, so an auth
   * code cannot be redeemed twice even if two requests arrive together.
   */
  async claim(id: string): Promise<boolean> {
    const claimed = await this.db
      .update(oauthFlow)
      .set({ consumedAt: new Date() })
      .where(and(eq(oauthFlow.id, id), isNull(oauthFlow.consumedAt)))
      .returning({ id: oauthFlow.id });
    return claimed.length > 0;
  }
}
