import type { Auth } from "../../auth";
import type { SocialProvider } from "../../auth";
import type { Env } from "../../env";
import { randomToken } from "../../lib/encoding";
import { errors, GotrueError, mapAuthError } from "../errors";
import { toGotrueUser, type GotrueUser } from "../user";
import type { IRefreshTokenRepository } from "../repositories/refresh-token.repository";
import type { ISessionRepository, SessionRow } from "../repositories/session.repository";
import type { IUserRepository, UserRow } from "../repositories/user.repository";

/** GoTrue's session JSON, as consumed by `@supabase/auth-js`. */
export interface GotrueSession {
  access_token: string;
  token_type: "bearer";
  expires_in: number;
  expires_at: number;
  refresh_token: string;
  user: GotrueUser;
}

export interface ISessionService {
  issueSession(sessionToken: string): Promise<GotrueSession>;
  rotateSession(presented: string): Promise<GotrueSession>;
  startSession(userId: string): Promise<string>;
  revokeSession(sessionId: string): Promise<void>;
  revokeUserSessions(userId: string, opts?: { exceptSessionId?: string }): Promise<void>;
  getSessionRow(sessionId: string): Promise<SessionRow | undefined>;
  elevateAal2(sessionId: string): Promise<void>;
  signInEmailPassword(args: { email: string; password: string }): Promise<GotrueSession>;
  signInPhonePassword(args: { phone: string; password: string }): Promise<GotrueSession>;
  signInWithIdToken(args: {
    provider: SocialProvider;
    idToken: string;
    accessToken?: string;
    nonce?: string;
  }): Promise<GotrueSession>;
  resolveFromHeaders(headers: Headers): ReturnType<Auth["api"]["getSession"]>;
}

/** Session issue/rotation/revocation and password/id-token sign-in. */
export class SessionService implements ISessionService {
  constructor(
    private readonly auth: Auth,
    private readonly cfg: Env,
    private readonly sessions: ISessionRepository,
    private readonly refreshTokens: IRefreshTokenRepository,
    private readonly users: IUserRepository,
  ) {}

  /**
   * Mints an access token for a better-auth session token by delegating to the
   * `jwt` plugin, so the JWT is signed with the current key and carries the
   * claim set defined in `createAuth`.
   */
  private async signAccessToken(sessionToken: string): Promise<string> {
    const result = await this.auth.api.getToken({
      headers: new Headers({ authorization: `Bearer ${sessionToken}` }),
    });
    if (!result?.token) {
      throw errors.internal("Failed to issue access token");
    }
    return result.token;
  }

  private async issueRefreshToken(args: {
    userId: string;
    sessionId: string;
    parent?: string;
  }): Promise<string> {
    const token = randomToken();
    const now = new Date();
    await this.refreshTokens.insert({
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

  /** The GoTrue session envelope shared by issue and rotate. */
  private toGotrueSession(
    accessToken: string,
    refreshToken: string,
    userRow: UserRow,
  ): GotrueSession {
    const expiresIn = Number(this.cfg.JWT_EXP ?? 3600);
    return {
      access_token: accessToken,
      token_type: "bearer",
      expires_in: expiresIn,
      expires_at: Math.floor(Date.now() / 1000) + expiresIn,
      refresh_token: refreshToken,
      user: toGotrueUser(userRow),
    };
  }

  /**
   * Turns a freshly created better-auth session into the GoTrue session
   * payload: a signed access token plus an opaque, rotating refresh token.
   */
  async issueSession(sessionToken: string): Promise<GotrueSession> {
    const row = await this.sessions.findByToken(sessionToken);
    if (!row) throw errors.unauthorized("session_not_found", "Session not found");

    const userRow = await this.users.findById(row.userId);
    if (!userRow) throw errors.unauthorized("user_not_found", "User from session not found");

    const accessToken = await this.signAccessToken(sessionToken);
    const refresh = await this.issueRefreshToken({ userId: row.userId, sessionId: row.id });
    return this.toGotrueSession(accessToken, refresh, userRow);
  }

  /**
   * Exchanges a refresh token for a new session, rotating the token.
   *
   * Presenting an already-revoked token means the token leaked and was
   * replayed, so the whole rotation family is killed rather than just
   * rejecting the call.
   */
  async rotateSession(presented: string): Promise<GotrueSession> {
    const row = await this.refreshTokens.findByToken(presented);
    if (!row) throw errors.invalidGrant("Invalid Refresh Token: Refresh Token Not Found");

    if (row.revoked) {
      await this.refreshTokens.revokeBySession(row.sessionId);
      await this.sessions.delete(row.sessionId);
      throw errors.invalidGrant("Invalid Refresh Token: Already Used");
    }

    const sessionRow = await this.sessions.findById(row.sessionId);
    if (!sessionRow) throw errors.invalidGrant("Invalid Refresh Token: Session Not Found");
    if (new Date(sessionRow.expiresAt).getTime() <= Date.now()) {
      throw errors.invalidGrant("Invalid Refresh Token: Session Expired");
    }

    const userRow = await this.users.findById(row.userId);
    if (!userRow) throw errors.invalidGrant("Invalid Refresh Token: User Not Found");

    if (!(await this.refreshTokens.claim(row.id))) {
      // Another concurrent request rotated this token first.
      throw errors.invalidGrant("Invalid Refresh Token: Already Used");
    }

    const accessToken = await this.signAccessToken(sessionRow.token);
    const next = await this.issueRefreshToken({
      userId: row.userId,
      sessionId: row.sessionId,
      parent: presented,
    });
    return this.toGotrueSession(accessToken, next, userRow);
  }

  /**
   * Starts a session for a user the shim has already authenticated by other
   * means (a consumed magic link or OTP). better-auth exposes no public API
   * for "sign in as this user id", so this drops to the internal adapter —
   * the same call its own sign-in endpoints make.
   */
  async startSession(userId: string): Promise<string> {
    const ctx = await this.auth.$context;
    const created = await ctx.internalAdapter.createSession(userId);
    if (!created?.token) throw errors.internal("Failed to create session");
    return created.token;
  }

  /** Revokes every refresh token bound to a session, then drops the session. */
  async revokeSession(sessionId: string): Promise<void> {
    await this.refreshTokens.revokeBySession(sessionId);
    await this.sessions.delete(sessionId);
  }

  /**
   * Revokes every session for a user, optionally sparing one.
   *
   * Backs `signOut({scope})`: "global" ends every session, "others" leaves the
   * caller signed in. Already-issued access tokens stay valid until they
   * expire — they are verified by signature, not looked up — so the practical
   * bound on a global sign-out is JWT_EXP.
   */
  async revokeUserSessions(
    userId: string,
    opts?: { exceptSessionId?: string },
  ): Promise<void> {
    const sessions = await this.sessions.listByUser(userId);
    for (const row of sessions) {
      if (opts?.exceptSessionId && row.id === opts.exceptSessionId) continue;
      await this.revokeSession(row.id);
    }
  }

  getSessionRow(sessionId: string): Promise<SessionRow | undefined> {
    return this.sessions.findById(sessionId);
  }

  /** Raises a session to aal2 after a successful MFA verification. */
  elevateAal2(sessionId: string): Promise<void> {
    return this.sessions.setAal(sessionId, "aal2");
  }

  /** Password sign-in for an email account, via better-auth. */
  async signInEmailPassword(args: { email: string; password: string }): Promise<GotrueSession> {
    let result: Awaited<ReturnType<Auth["api"]["signInEmail"]>>;
    try {
      result = await this.auth.api.signInEmail({
        body: { email: args.email, password: args.password },
      });
    } catch (err) {
      throw mapAuthError(err, { oauth: true });
    }
    if (!result.token) throw errors.invalidGrant("Invalid login credentials");

    await this.users.update(result.user.id, { lastSignInAt: new Date() });
    return this.issueSession(result.token);
  }

  /**
   * Password sign-in for a phone-only account.
   *
   * better-auth's signInEmail is keyed on the email address, and a phone
   * user's stored address is synthetic, so the credential is checked directly
   * and the session started the same way the magic-link path does.
   */
  async signInPhonePassword(args: { phone: string; password: string }): Promise<GotrueSession> {
    const invalid = () => errors.invalidGrant("Invalid login credentials");

    const target = await this.users.findByPhone(args.phone);
    if (!target) throw invalid();

    const ctx = await this.auth.$context;
    const accounts = await ctx.internalAdapter.findAccounts(target.id);
    const credential = accounts.find((a) => a.providerId === "credential");
    if (!credential?.password) throw invalid();

    const ok = await ctx.password.verify({
      hash: credential.password,
      password: args.password,
    });
    if (!ok) throw invalid();

    if (!target.phoneConfirmedAt) {
      throw new GotrueError(400, "phone_not_confirmed", "Phone not confirmed");
    }

    const sessionToken = await this.startSession(target.id);
    await this.users.updateByPhone(args.phone, { lastSignInAt: new Date() });
    return this.issueSession(sessionToken);
  }

  /**
   * `signInWithIdToken()`: a native SDK (Google One Tap, Sign in with Google
   * on Android/iOS) hands the app an ID token, and the app trades it here for
   * a session. Verification (issuer, audience, signature against the
   * provider's JWKS, nonce) is better-auth's.
   */
  async signInWithIdToken(args: {
    provider: SocialProvider;
    idToken: string;
    accessToken?: string;
    nonce?: string;
  }): Promise<GotrueSession> {
    let result: Awaited<ReturnType<Auth["api"]["signInSocial"]>>;
    try {
      result = await this.auth.api.signInSocial({
        body: {
          provider: args.provider,
          idToken: {
            token: args.idToken,
            accessToken: args.accessToken,
            nonce: args.nonce,
          },
        },
      });
    } catch (err) {
      const code = (err as { body?: { code?: string } })?.body?.code ?? "";
      if (code === "ID_TOKEN_NOT_SUPPORTED" || code === "PROVIDER_NOT_FOUND") {
        throw errors.badRequest(
          "validation_failed",
          `Custom OIDC provider "${args.provider}" not allowed`,
        );
      }
      if (code === "INVALID_TOKEN" || code === "FAILED_TO_GET_USER_INFO") {
        throw errors.invalidRequest("Bad ID token");
      }
      if (code === "USER_EMAIL_NOT_FOUND") {
        throw errors.invalidRequest("Bad ID token");
      }
      throw mapAuthError(err, { oauth: true });
    }
    if (!("token" in result) || !result.token || !result.user) {
      throw errors.invalidRequest("Bad ID token");
    }

    await this.users.update(result.user.id, {
      lastSignInAt: new Date(),
      appMetadata: JSON.stringify({ provider: args.provider, providers: [args.provider] }),
      updatedAt: new Date(),
    });
    return this.issueSession(result.token);
  }

  /**
   * Reads the session better-auth set on the incoming request (the OAuth
   * callback rides its cookie).
   */
  resolveFromHeaders(headers: Headers): ReturnType<Auth["api"]["getSession"]> {
    return this.auth.api.getSession({ headers });
  }
}
