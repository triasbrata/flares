import { eq } from "drizzle-orm";

import type { Db } from "../../auth";
import { restPolicy } from "../../db/schema";

export type PolicyRow = typeof restPolicy.$inferSelect;
export type PolicyInsert = typeof restPolicy.$inferInsert;
export type PolicyPatch = Partial<PolicyInsert>;

export interface IPolicyAdminRepository {
  list(table?: string): Promise<PolicyRow[]>;
  insert(values: PolicyInsert): Promise<PolicyRow | undefined>;
  update(id: number, values: PolicyPatch): Promise<PolicyRow | undefined>;
  delete(id: number): Promise<PolicyRow | undefined>;
}

/**
 * Full CRUD on the `rest_policy` table for the admin surface. The REST
 * surface's own `PolicyRepository` (src/rest/repositories) reads a narrower
 * projection; this one owns the writes.
 */
export class PolicyAdminRepository implements IPolicyAdminRepository {
  constructor(private readonly db: Db) {}

  list(table?: string): Promise<PolicyRow[]> {
    return table
      ? this.db.select().from(restPolicy).where(eq(restPolicy.tableName, table))
      : this.db.select().from(restPolicy);
  }

  async insert(values: PolicyInsert): Promise<PolicyRow | undefined> {
    const [row] = await this.db.insert(restPolicy).values(values).returning();
    return row;
  }

  async update(id: number, values: PolicyPatch): Promise<PolicyRow | undefined> {
    const [row] = await this.db
      .update(restPolicy)
      .set(values)
      .where(eq(restPolicy.id, id))
      .returning();
    return row;
  }

  async delete(id: number): Promise<PolicyRow | undefined> {
    const [row] = await this.db
      .delete(restPolicy)
      .where(eq(restPolicy.id, id))
      .returning();
    return row;
  }
}
