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
    /** Address awaiting confirmation from an `email_change` token, if any. */
    emailChange: text("emailChange"),
    /** Number awaiting confirmation from a `phone_change` token, if any. */
    phoneChange: text("phoneChange"),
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
    /**
     * Authenticator assurance level for this session: "aal1" after a single
     * factor, "aal2" once a second factor has been verified. Tracked per
     * session, since one signed-in user can hold sessions at both levels.
     */
    aal: text("aal").notNull().default("aal1"),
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

/**
 * One-time tokens behind magic links, email OTP and password recovery.
 *
 * better-auth ships magic-link and email-otp plugins, but they own their own
 * endpoints and token formats. GoTrue's `/verify` accepts either a `token`
 * (paired with the email) or a `token_hash` lifted straight out of the emailed
 * link, across several `type` values — so the tokens are minted here instead,
 * where that contract can be matched exactly.
 */
export const oneTimeToken = sqliteTable(
  "one_time_token",
  {
    id: text("id").primaryKey(),
    userId: text("userId")
      .notNull()
      .references(() => user.id, { onDelete: "cascade" }),
    /** Email address or phone number the code was sent to. */
    identifier: text("identifier").notNull(),
    /** "email" or "sms" — which channel delivered it. */
    channel: text("channel").notNull().default("email"),
    /** sha256(`${identifier}:${token}`), hex. Only the hash is stored. */
    tokenHash: text("tokenHash").notNull(),
    /** magiclink | signup | recovery | email | email_change | sms | phone_change | invite */
    type: text("type").notNull(),
    redirectTo: text("redirectTo"),
    expiresAt: integer("expiresAt", { mode: "timestamp" }).notNull(),
    consumedAt: integer("consumedAt", { mode: "timestamp" }),
    createdAt: integer("createdAt", { mode: "timestamp" }).notNull(),
  },
  (t) => [
    uniqueIndex("one_time_token_hash_unique").on(t.tokenHash),
    index("one_time_token_identifier_type_idx").on(t.identifier, t.type),
    index("one_time_token_userId_idx").on(t.userId),
  ],
);

/**
 * Tracks one OAuth sign-in from /authorize through to the redirect back.
 *
 * It carries the GoTrue-side parameters better-auth's own state does not know
 * about — where to send the browser afterwards, and the PKCE challenge — and
 * then becomes the store for the authorisation code when the client asked for
 * the PKCE flow.
 */
export const oauthFlow = sqliteTable(
  "oauth_flow",
  {
    id: text("id").primaryKey(),
    provider: text("provider").notNull(),
    redirectTo: text("redirectTo").notNull(),
    codeChallenge: text("codeChallenge"),
    codeChallengeMethod: text("codeChallengeMethod"),
    /** Set once the provider round trip succeeds; exchanged at /token. */
    authCode: text("authCode"),
    /** better-auth session created for the signed-in user. */
    sessionId: text("sessionId"),
    consumedAt: integer("consumedAt", { mode: "timestamp" }),
    expiresAt: integer("expiresAt", { mode: "timestamp" }).notNull(),
    createdAt: integer("createdAt", { mode: "timestamp" }).notNull(),
  },
  (t) => [uniqueIndex("oauth_flow_auth_code_unique").on(t.authCode)],
);

/** An enrolled second factor. Only TOTP is supported. */
export const mfaFactor = sqliteTable(
  "mfa_factor",
  {
    id: text("id").primaryKey(),
    userId: text("userId")
      .notNull()
      .references(() => user.id, { onDelete: "cascade" }),
    friendlyName: text("friendlyName"),
    factorType: text("factorType").notNull().default("totp"),
    /** "unverified" until a first correct code proves the app was set up. */
    status: text("status").notNull().default("unverified"),
    /** Base32 TOTP shared secret. */
    secret: text("secret").notNull(),
    createdAt: integer("createdAt", { mode: "timestamp" }).notNull(),
    updatedAt: integer("updatedAt", { mode: "timestamp" }).notNull(),
  },
  (t) => [index("mfa_factor_userId_idx").on(t.userId)],
);

/**
 * One attempt to satisfy a factor. Challenges are single-use and short-lived,
 * so a captured code cannot be replayed against a fresh challenge.
 */
export const mfaChallenge = sqliteTable(
  "mfa_challenge",
  {
    id: text("id").primaryKey(),
    factorId: text("factorId")
      .notNull()
      .references(() => mfaFactor.id, { onDelete: "cascade" }),
    expiresAt: integer("expiresAt", { mode: "timestamp" }).notNull(),
    verifiedAt: integer("verifiedAt", { mode: "timestamp" }),
    createdAt: integer("createdAt", { mode: "timestamp" }).notNull(),
  },
  (t) => [index("mfa_challenge_factorId_idx").on(t.factorId)],
);

/**
 * Fixed-window counters for rate limiting. Kept in D1 rather than KV so a
 * limit check is one atomic upsert with no extra binding.
 */
export const rateLimit = sqliteTable("rate_limit", {
  key: text("key").primaryKey(),
  count: integer("count").notNull(),
  /** Unix milliseconds when the current window opened. */
  windowStart: integer("windowStart").notNull(),
});

/**
 * Row-level-security policies for the /rest/v1 surface. SQLite has no native
 * RLS, so policies live here and are compiled into every REST query.
 *
 * Modeled on Postgres policies: `usingExpr` filters visible/affected rows
 * (select/update/delete), `checkExpr` validates new rows (insert/update).
 * Expressions are raw SQL over the table's columns plus `auth.uid()`,
 * `auth.role()` and `auth.email()`, which are bound server-side from the
 * verified JWT. Policies for the same table+operation combine with OR
 * (permissive), exactly like Postgres. No policy for a role = deny.
 *
 * Developers insert rows via their own migrations / `wrangler d1 execute`;
 * `service_role` bypasses policies entirely, mirroring Supabase.
 */
export const restPolicy = sqliteTable(
  "rest_policy",
  {
    id: integer("id").primaryKey({ autoIncrement: true }),
    /** Optional human label, like a Postgres policy name. */
    name: text("name"),
    tableName: text("tableName").notNull(),
    /** select | insert | update | delete | all */
    operation: text("operation").notNull(),
    /** Comma-separated roles the policy applies to: anon, authenticated, or "*". */
    roles: text("roles").notNull().default("authenticated"),
    usingExpr: text("usingExpr"),
    checkExpr: text("checkExpr"),
  },
  (t) => [index("rest_policy_table_idx").on(t.tableName)],
);

/**
 * Runtime configuration overrides, editable without a redeploy.
 *
 * Each row overrides one `Env` var: at request time `resolveConfig` overlays
 * these onto the deployment's env (see src/lib/config.ts). Secret-classed keys
 * (provider secrets, static API keys) are stored encrypted with
 * BETTER_AUTH_SECRET and flagged here; `BETTER_AUTH_SECRET` itself is never
 * overridable, so a D1 leak cannot yield the key that decrypts the rest.
 *
 * This table is part of `schema`, so introspection lists it as internal and
 * the /rest/v1 surface never exposes it — it is reached only through the
 * service-role-gated admin config endpoint.
 */
export const config = sqliteTable("config", {
  /** The `Env` var name this row overrides, e.g. "DISABLE_SIGNUP". */
  key: text("key").primaryKey(),
  /** Plaintext value, or AES-GCM ciphertext when `encrypted` is set. */
  value: text("value").notNull(),
  /** 1 when `value` is encrypted (secret-classed key). */
  encrypted: integer("encrypted", { mode: "boolean" }).notNull().default(false),
  updatedAt: integer("updatedAt", { mode: "timestamp" }).notNull(),
});

export const schema = {
  user,
  session,
  account,
  verification,
  jwks,
  refreshToken,
  oneTimeToken,
  oauthFlow,
  mfaFactor,
  mfaChallenge,
  rateLimit,
  restPolicy,
  config,
};
