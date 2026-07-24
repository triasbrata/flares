import { eq } from "drizzle-orm";

import type { Db } from "../../auth";
import { restPolicy } from "../../db/schema";

export interface PolicyRow {
  operation: string;
  roles: string;
  usingExpr: string | null;
  checkExpr: string | null;
}

export interface IPolicyRepository {
  listForTable(table: string): Promise<PolicyRow[]>;
}

/** Reads on the `rest_policy` table (writes belong to the admin surface). */
export class PolicyRepository implements IPolicyRepository {
  constructor(private readonly db: Db) {}

  listForTable(table: string): Promise<PolicyRow[]> {
    return this.db
      .select({
        operation: restPolicy.operation,
        roles: restPolicy.roles,
        usingExpr: restPolicy.usingExpr,
        checkExpr: restPolicy.checkExpr,
      })
      .from(restPolicy)
      .where(eq(restPolicy.tableName, table));
  }
}
