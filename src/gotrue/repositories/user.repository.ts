import { eq } from "drizzle-orm";

import type { Db } from "../../auth";
import { user as userTable } from "../../db/schema";
import { normalizePhone } from "../../lib/sms";

export type UserRow = typeof userTable.$inferSelect;
export type UserPatch = Partial<typeof userTable.$inferInsert>;

export interface IUserRepository {
  findById(id: string): Promise<UserRow | undefined>;
  findByEmail(email: string): Promise<UserRow | undefined>;
  findByPhone(phone: string): Promise<UserRow | undefined>;
  update(id: string, patch: UserPatch): Promise<void>;
  updateByPhone(phone: string, patch: UserPatch): Promise<void>;
}

/**
 * All direct reads/writes on the `user` table. Emails compare lowercased,
 * phone numbers in E.164 — normalization lives here so no caller can forget it.
 */
export class UserRepository implements IUserRepository {
  constructor(private readonly db: Db) {}

  findById(id: string): Promise<UserRow | undefined> {
    return this.db.query.user.findFirst({ where: eq(userTable.id, id) });
  }

  findByEmail(email: string): Promise<UserRow | undefined> {
    return this.db.query.user.findFirst({ where: eq(userTable.email, email.toLowerCase()) });
  }

  findByPhone(phone: string): Promise<UserRow | undefined> {
    return this.db.query.user.findFirst({ where: eq(userTable.phone, normalizePhone(phone)) });
  }

  async update(id: string, patch: UserPatch): Promise<void> {
    await this.db.update(userTable).set(patch).where(eq(userTable.id, id));
  }

  async updateByPhone(phone: string, patch: UserPatch): Promise<void> {
    await this.db
      .update(userTable)
      .set(patch)
      .where(eq(userTable.phone, normalizePhone(phone)));
  }
}
