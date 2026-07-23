import { eq } from "drizzle-orm";

import type { Db } from "../../auth";
import { account as accountTable } from "../../db/schema";

export type AccountRow = typeof accountTable.$inferSelect;

export interface IAccountRepository {
  listByUser(userId: string): Promise<AccountRow[]>;
}

/**
 * Reads on the `account` table (better-auth's linked sign-in methods).
 * Writes stay with better-auth's internal adapter — it owns this table.
 */
export class AccountRepository implements IAccountRepository {
  constructor(private readonly db: Db) {}

  listByUser(userId: string): Promise<AccountRow[]> {
    return this.db.query.account.findMany({ where: eq(accountTable.userId, userId) });
  }
}
