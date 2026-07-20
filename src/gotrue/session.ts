import { and, eq } from "drizzle-orm";

import type { Auth, Db } from "../auth";
import type { Env } from "../env";
import { refreshToken, session as sessionTable, user as userTable } from "../db/schema";
import { errors } from "./errors";
import { toGotrueUser, type GotrueUser } from "./user";

/** GoTrue's session JSON, as consumed by `@supabase/auth-js`. */
export interface GotrueSession {
  access_token: string;
  token_type: "bearer";
  expires_in: number;
  expires_at: number;
  refresh_token: string;
  user: GotrueUser;
}

function randomToken(): string {
  const bytes = crypto.getRandomValues(new Uint8Array(32));
  // base64url, so the token survives being placed in URLs and headers.
  return btoa(String.fromCharCode(...bytes))
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/, "");
}

function bearerHeaders(sessionToken: string): Headers {
  return new Headers({ authorization: `Bearer ${sessionToken}` });
}

/**
 * Mints an access token for a better-auth session token by delegating to the
 * `jwt` plugin, so the JWT is signed with the current key and carries the
 * claim set defined in `createAuth`.
 */
async function signAccessToken(auth: Auth, sessionToken: string): Promise<string> {
  const result = await auth.api.getToken({ headers: bearerHeaders(sessionToken) });
  if (!result?.token) {
    throw errors.internal("Failed to issue access token");
  }
  return result.token;
}

async function issueRefreshToken(
  db: Db,
  args: { userId: string; sessionId: string; parent?: string },
): Promise<string> {
  const token = randomToken();
  const now = new Date();
  await db.insert(refreshToken).values({
    id: crypto.randomUUID(),
    token,
    userId: args.userId,
    sessionId: args.sessionId,
    parent: args.parent ?? null,
    revoked: false,
    createdAt: now,
    updatedAt: now,
  });
  return token;
}

/**
 * Turns a freshly created better-auth session into the GoTrue session payload:
 * a signed access token plus an opaque, rotating refresh token.
 */
export async function issueSession(
  auth: Auth,
  db: Db,
  env: Env,
  sessionToken: string,
): Promise<GotrueSession> {
  const row = await db.query.session.findFirst({
    where: eq(sessionTable.token, sessionToken),
  });
  if (!row) throw errors.unauthorized("session_not_found", "Session not found");

  const userRow = await db.query.user.findFirst({ where: eq(userTable.id, row.userId) });
  if (!userRow) throw errors.unauthorized("user_not_found", "User from session not found");

  const accessToken = await signAccessToken(auth, sessionToken);
  const refresh = await issueRefreshToken(db, { userId: row.userId, sessionId: row.id });

  const expiresIn = Number(env.JWT_EXP ?? 3600);
  return {
    access_token: accessToken,
    token_type: "bearer",
    expires_in: expiresIn,
    expires_at: Math.floor(Date.now() / 1000) + expiresIn,
    refresh_token: refresh,
    user: toGotrueUser(userRow),
  };
}

/**
 * Exchanges a refresh token for a new session, rotating the token.
 *
 * Presenting an already-revoked token means the token leaked and was replayed,
 * so the whole rotation family is killed rather than just rejecting the call.
 */
export async function rotateSession(
  auth: Auth,
  db: Db,
  env: Env,
  presented: string,
): Promise<GotrueSession> {
  const row = await db.query.refreshToken.findFirst({
    where: eq(refreshToken.token, presented),
  });
  if (!row) throw errors.invalidGrant("Invalid Refresh Token: Refresh Token Not Found");

  if (row.revoked) {
    await db
      .update(refreshToken)
      .set({ revoked: true, updatedAt: new Date() })
      .where(eq(refreshToken.sessionId, row.sessionId));
    await db.delete(sessionTable).where(eq(sessionTable.id, row.sessionId));
    throw errors.invalidGrant("Invalid Refresh Token: Already Used");
  }

  const sessionRow = await db.query.session.findFirst({
    where: eq(sessionTable.id, row.sessionId),
  });
  if (!sessionRow) throw errors.invalidGrant("Invalid Refresh Token: Session Not Found");
  if (new Date(sessionRow.expiresAt).getTime() <= Date.now()) {
    throw errors.invalidGrant("Invalid Refresh Token: Session Expired");
  }

  const userRow = await db.query.user.findFirst({ where: eq(userTable.id, row.userId) });
  if (!userRow) throw errors.invalidGrant("Invalid Refresh Token: User Not Found");

  const rotated = await db
    .update(refreshToken)
    .set({ revoked: true, updatedAt: new Date() })
    .where(and(eq(refreshToken.id, row.id), eq(refreshToken.revoked, false)))
    .returning({ id: refreshToken.id });
  if (rotated.length === 0) {
    // Another concurrent request rotated this token first.
    throw errors.invalidGrant("Invalid Refresh Token: Already Used");
  }

  const accessToken = await signAccessToken(auth, sessionRow.token);
  const next = await issueRefreshToken(db, {
    userId: row.userId,
    sessionId: row.sessionId,
    parent: presented,
  });

  const expiresIn = Number(env.JWT_EXP ?? 3600);
  return {
    access_token: accessToken,
    token_type: "bearer",
    expires_in: expiresIn,
    expires_at: Math.floor(Date.now() / 1000) + expiresIn,
    refresh_token: next,
    user: toGotrueUser(userRow),
  };
}

/**
 * Starts a session for a user the shim has already authenticated by other
 * means (a consumed magic link or OTP). better-auth exposes no public API for
 * "sign in as this user id", so this drops to the internal adapter — the same
 * call its own sign-in endpoints make.
 */
export async function startSession(auth: Auth, userId: string): Promise<string> {
  const ctx = await auth.$context;
  const created = await ctx.internalAdapter.createSession(userId);
  if (!created?.token) throw errors.internal("Failed to create session");
  return created.token;
}

/** Revokes every refresh token bound to a session, then drops the session. */
export async function revokeSession(db: Db, sessionId: string): Promise<void> {
  await db
    .update(refreshToken)
    .set({ revoked: true, updatedAt: new Date() })
    .where(eq(refreshToken.sessionId, sessionId));
  await db.delete(sessionTable).where(eq(sessionTable.id, sessionId));
}

/**
 * Revokes every session for a user, optionally sparing one.
 *
 * Backs `signOut({scope})`: "global" ends every session, "others" leaves the
 * caller signed in. Already-issued access tokens stay valid until they expire
 * — they are verified by signature, not looked up — so the practical bound on
 * a global sign-out is JWT_EXP.
 */
export async function revokeUserSessions(
  db: Db,
  userId: string,
  opts?: { exceptSessionId?: string },
): Promise<void> {
  const sessions = await db.query.session.findMany({
    where: eq(sessionTable.userId, userId),
  });

  for (const row of sessions) {
    if (opts?.exceptSessionId && row.id === opts.exceptSessionId) continue;
    await revokeSession(db, row.id);
  }
}
