import { index, integer, sqliteTable, text, uniqueIndex } from "drizzle-orm/sqlite-core";

/**
 * Column names mirror better-auth's `getAuthTables()` output exactly (v1.6.23).
 * Anything added on top of that is a GoTrue-compatibility field and is also
 * declared in `user.additionalFields` in src/auth.ts, otherwise better-auth
 * strips it from its query/output layer.
 */
export const user = sqliteTable(
  "user",
  {
    id: text("id").primaryKey(),

    // better-auth core
    name: text("name").notNull().default(""),
    email: text("email").notNull(),
    emailVerified: integer("emailVerified", { mode: "boolean" }).notNull().default(false),
    image: text("image"),
    createdAt: integer("createdAt", { mode: "timestamp" }).notNull(),
    updatedAt: integer("updatedAt", { mode: "timestamp" }).notNull(),

    // anonymous plugin
    isAnonymous: integer("isAnonymous", { mode: "boolean" }).default(false),

    // GoTrue compatibility
    aud: text("aud").notNull().default("authenticated"),
    role: text("role").notNull().default("authenticated"),
    phone: text("phone"),
    emailConfirmedAt: integer("emailConfirmedAt", { mode: "timestamp" }),
    phoneConfirmedAt: integer("phoneConfirmedAt", { mode: "timestamp" }),
    lastSignInAt: integer("lastSignInAt", { mode: "timestamp" }),
    bannedUntil: integer("bannedUntil", { mode: "timestamp" }),
    deletedAt: integer("deletedAt", { mode: "timestamp" }),
    isSsoUser: integer("isSsoUser", { mode: "boolean" }).notNull().default(false),
    /** JSON blob. GoTrue `app_metadata` — server-controlled, not user writable. */
    appMetadata: text("appMetadata").notNull().default("{}"),
    /** JSON blob. GoTrue `user_metadata` — set from signUp `data` / updateUser `data`. */
    userMetadata: text("userMetadata").notNull().default("{}"),
  },
  (t) => [
    // Anonymous users have no email, so a plain UNIQUE would collide on repeat
    // anonymous sign-ins once more than one row stores the same placeholder.
    uniqueIndex("user_email_unique").on(t.email),
    index("user_phone_idx").on(t.phone),
  ],
);

export const session = sqliteTable(
  "session",
  {
    id: text("id").primaryKey(),
    expiresAt: integer("expiresAt", { mode: "timestamp" }).notNull(),
    token: text("token").notNull(),
    createdAt: integer("createdAt", { mode: "timestamp" }).notNull(),
    updatedAt: integer("updatedAt", { mode: "timestamp" }).notNull(),
    ipAddress: text("ipAddress"),
    userAgent: text("userAgent"),
    userId: text("userId")
      .notNull()
      .references(() => user.id, { onDelete: "cascade" }),
  },
  (t) => [uniqueIndex("session_token_unique").on(t.token), index("session_userId_idx").on(t.userId)],
);

export const account = sqliteTable(
  "account",
  {
    id: text("id").primaryKey(),
    accountId: text("accountId").notNull(),
    providerId: text("providerId").notNull(),
    userId: text("userId")
      .notNull()
      .references(() => user.id, { onDelete: "cascade" }),
    accessToken: text("accessToken"),
    refreshToken: text("refreshToken"),
    idToken: text("idToken"),
    accessTokenExpiresAt: integer("accessTokenExpiresAt", { mode: "timestamp" }),
    refreshTokenExpiresAt: integer("refreshTokenExpiresAt", { mode: "timestamp" }),
    scope: text("scope"),
    password: text("password"),
    createdAt: integer("createdAt", { mode: "timestamp" }).notNull(),
    updatedAt: integer("updatedAt", { mode: "timestamp" }).notNull(),
  },
  (t) => [
    index("account_userId_idx").on(t.userId),
    uniqueIndex("account_provider_unique").on(t.providerId, t.accountId),
  ],
);

export const verification = sqliteTable(
  "verification",
  {
    id: text("id").primaryKey(),
    identifier: text("identifier").notNull(),
    value: text("value").notNull(),
    expiresAt: integer("expiresAt", { mode: "timestamp" }).notNull(),
    createdAt: integer("createdAt", { mode: "timestamp" }).notNull(),
    updatedAt: integer("updatedAt", { mode: "timestamp" }).notNull(),
  },
  (t) => [index("verification_identifier_idx").on(t.identifier)],
);

/** Signing keys for the `jwt` plugin. `privateKey` is encrypted with BETTER_AUTH_SECRET. */
export const jwks = sqliteTable("jwks", {
  id: text("id").primaryKey(),
  publicKey: text("publicKey").notNull(),
  privateKey: text("privateKey").notNull(),
  createdAt: integer("createdAt", { mode: "timestamp" }).notNull(),
  expiresAt: integer("expiresAt", { mode: "timestamp" }),
});

/**
 * GoTrue-style refresh tokens. Not a better-auth table.
 *
 * better-auth's own session token is a long-lived cookie value; GoTrue clients
 * expect an opaque refresh_token that rotates on every use and can be revoked
 * as a family. We issue our own and map each one to a better-auth session.
 */
export const refreshToken = sqliteTable(
  "refresh_token",
  {
    id: text("id").primaryKey(),
    token: text("token").notNull(),
    userId: text("userId")
      .notNull()
      .references(() => user.id, { onDelete: "cascade" }),
    /** better-auth session.id this token refreshes. */
    sessionId: text("sessionId")
      .notNull()
      .references(() => session.id, { onDelete: "cascade" }),
    /** Token this one replaced, for reuse detection across a rotation family. */
    parent: text("parent"),
    revoked: integer("revoked", { mode: "boolean" }).notNull().default(false),
    createdAt: integer("createdAt", { mode: "timestamp" }).notNull(),
    updatedAt: integer("updatedAt", { mode: "timestamp" }).notNull(),
  },
  (t) => [
    uniqueIndex("refresh_token_token_unique").on(t.token),
    index("refresh_token_sessionId_idx").on(t.sessionId),
    index("refresh_token_userId_idx").on(t.userId),
  ],
);

export const schema = { user, session, account, verification, jwks, refreshToken };
