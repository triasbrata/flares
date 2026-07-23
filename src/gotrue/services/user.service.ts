import type { Auth } from "../../auth";
import type { Env } from "../../env";
import type { AccessTokenClaims } from "../../lib/jwt";
import { parseJson } from "../../lib/json";
import { normalizePhone } from "../../lib/sms";
import { errors, GotrueError, mapAuthError } from "../errors";
import { publicEmail, syntheticPhoneEmail, toGotrueUser, type GotrueUser } from "../user";
import type { IAccountRepository } from "../repositories/account.repository";
import type { IUserRepository, UserPatch, UserRow } from "../repositories/user.repository";
import type { IMfaService, GotrueFactor } from "./mfa.service";
import { toGotrueFactor } from "./mfa.service";
import type { IOtpService } from "./otp.service";
import type { ISessionService } from "./session.service";

export interface IUserService {
  loadUser(id: string): Promise<UserRow>;
  userResponse(id: string): Promise<GotrueUser & { factors: GotrueFactor[] }>;
  findByEmail(email: string): Promise<UserRow | undefined>;
  findByPhone(phone: string): Promise<UserRow | undefined>;
  stampGotrueColumns(
    userId: string,
    opts: {
      metadata?: Record<string, unknown>;
      provider?: string;
      signedIn?: boolean;
      skipEmailConfirm?: boolean;
    },
  ): Promise<void>;
  mergeUserMetadata(userId: string, data: Record<string, unknown>): Promise<void>;
  parkEmailChange(userId: string, nextEmail: string): Promise<void>;
  parkPhoneChange(userId: string, nextPhone: string): Promise<void>;
  setPassword(userId: string, password: string): Promise<void>;
  requireReauthentication(
    claims: AccessTokenClaims,
    current: UserRow,
    nonce: string | undefined,
  ): Promise<void>;
  signUpAnonymous(metadata: Record<string, unknown>): Promise<string>;
  signUpEmail(args: {
    email: string;
    password: string;
    metadata: Record<string, unknown>;
  }): Promise<{ userId: string; sessionToken: string | null }>;
  createPhoneUser(args: { phone: string; password?: string }): Promise<{ id: string }>;
  createPasswordlessUser(email: string): Promise<{ id: string }>;
  unlinkIdentity(userId: string, identityId: string): Promise<void>;
}

/** User lifecycle: creation, profile shaping, credential and metadata changes. */
export class UserService implements IUserService {
  constructor(
    private readonly auth: Auth,
    private readonly cfg: Env,
    private readonly users: IUserRepository,
    private readonly accounts: IAccountRepository,
    private readonly mfa: IMfaService,
    private readonly otp: IOtpService,
    private readonly sessions: ISessionService,
  ) {}

  async loadUser(id: string): Promise<UserRow> {
    const row = await this.users.findById(id);
    if (!row) throw errors.notFound("user_not_found", "User not found");
    return row;
  }

  /** Builds the user payload, including linked identities and enrolled factors. */
  async userResponse(id: string): Promise<GotrueUser & { factors: GotrueFactor[] }> {
    const row = await this.loadUser(id);
    const accounts = await this.accounts.listByUser(id);
    const factors = await this.mfa.listFactors(id);
    return {
      ...toGotrueUser(row, accounts),
      factors: factors.map(toGotrueFactor),
    };
  }

  findByEmail(email: string): Promise<UserRow | undefined> {
    return this.users.findByEmail(email);
  }

  findByPhone(phone: string): Promise<UserRow | undefined> {
    return this.users.findByPhone(phone);
  }

  /**
   * Applies the GoTrue-only columns better-auth does not manage. These are
   * marked `input: false` in the auth config, so they are written here
   * directly.
   */
  async stampGotrueColumns(
    userId: string,
    opts: {
      metadata?: Record<string, unknown>;
      provider?: string;
      signedIn?: boolean;
      skipEmailConfirm?: boolean;
    },
  ): Promise<void> {
    const now = new Date();
    const patch: UserPatch = { updatedAt: now };

    if (opts.metadata) patch.userMetadata = JSON.stringify(opts.metadata);
    if (opts.provider) {
      patch.appMetadata = JSON.stringify({
        provider: opts.provider,
        providers: [opts.provider],
      });
    }
    if (opts.signedIn) patch.lastSignInAt = now;
    if (this.cfg.MAILER_AUTOCONFIRM === "true" && !opts.skipEmailConfirm) {
      patch.emailConfirmedAt = now;
    }

    await this.users.update(userId, patch);
  }

  /** Shallow-merges `data` into the stored `user_metadata`, GoTrue-style. */
  async mergeUserMetadata(userId: string, data: Record<string, unknown>): Promise<void> {
    const row = await this.users.findById(userId);
    const merged = { ...parseJson(row?.userMetadata), ...data };
    await this.users.update(userId, {
      userMetadata: JSON.stringify(merged),
      updatedAt: new Date(),
    });
  }

  /**
   * Parks a new email address until a token sent to it is verified, so a
   * mistyped address cannot lock the account out. The switch happens at
   * /verify (see VerificationService).
   */
  async parkEmailChange(userId: string, nextEmail: string): Promise<void> {
    await this.users.update(userId, { emailChange: nextEmail, updatedAt: new Date() });
  }

  /** Parked, not applied — same reasoning as the email change above. */
  async parkPhoneChange(userId: string, nextPhone: string): Promise<void> {
    await this.users.update(userId, { phoneChange: nextPhone, updatedAt: new Date() });
  }

  /**
   * Sets a password for a user identified only by a valid access token — the
   * shape both `updateUser({password})` and the post-recovery reset need.
   *
   * better-auth's own change-password endpoint demands the current password,
   * which a recovery flow by definition cannot supply, so this writes the
   * credential account directly using better-auth's configured hasher.
   */
  async setPassword(userId: string, password: string): Promise<void> {
    const minLength = 6;
    if (password.length < minLength) {
      throw new GotrueError(
        422,
        "weak_password",
        `Password should be at least ${minLength} characters`,
      );
    }

    const ctx = await this.auth.$context;
    const hashed = await ctx.password.hash(password);
    const accounts = await ctx.internalAdapter.findAccounts(userId);
    const credential = accounts.find((a) => a.providerId === "credential");

    if (credential) {
      await ctx.internalAdapter.updatePassword(userId, hashed);
      return;
    }

    // Passwordless users (created through a magic link) have no credential
    // account yet, so setting a password creates one.
    await ctx.internalAdapter.linkAccount({
      userId,
      providerId: "credential",
      accountId: userId,
      password: hashed,
    });
  }

  /**
   * Enforces SECURITY_UPDATE_PASSWORD_REQUIRE_REAUTHENTICATION: changing the
   * password on a session older than 24 hours requires a nonce issued by
   * GET /reauthenticate. A recent sign-in is proof enough of identity — the
   * same rule (and the same error shapes) as GoTrue's UserUpdate.
   */
  async requireReauthentication(
    claims: AccessTokenClaims,
    current: UserRow,
    nonce: string | undefined,
  ): Promise<void> {
    if (this.cfg.SECURITY_UPDATE_PASSWORD_REQUIRE_REAUTHENTICATION !== "true") return;

    const sessionRow = claims.session_id
      ? await this.sessions.getSessionRow(claims.session_id)
      : undefined;
    const recent =
      sessionRow && Date.now() < new Date(sessionRow.createdAt).getTime() + 24 * 3_600_000;
    if (recent) return;

    if (!nonce) {
      throw errors.badRequest(
        "reauthentication_needed",
        "Password update requires reauthentication",
      );
    }

    const invalidNonce = () =>
      errors.unprocessable("reauthentication_not_valid", "Nonce has expired or is invalid");

    const email = publicEmail(current);
    const identifier = email || current.phone || "";
    if (!identifier) throw invalidNonce();

    try {
      await this.otp.consumeOtp({
        type: "reauthentication",
        token: nonce,
        identifier,
        channel: email ? "email" : "sms",
      });
    } catch {
      throw invalidNonce();
    }
  }

  /**
   * Anonymous sign-up via better-auth's anonymous plugin. Returns the session
   * token; the caller turns it into a GoTrue session.
   */
  async signUpAnonymous(metadata: Record<string, unknown>): Promise<string> {
    let anon: Awaited<ReturnType<Auth["api"]["signInAnonymous"]>>;
    try {
      anon = await this.auth.api.signInAnonymous();
    } catch (err) {
      throw mapAuthError(err);
    }
    if (!anon?.token) throw errors.internal("Failed to create anonymous user");

    await this.stampGotrueColumns(anon.user.id, {
      metadata,
      provider: "anonymous",
      signedIn: true,
      // An anonymous user has no email to confirm, so it must not inherit the
      // instance-wide autoconfirm stamp.
      skipEmailConfirm: true,
    });
    return anon.token;
  }

  /**
   * Email/password sign-up via better-auth. `sessionToken` is null when email
   * confirmation is required — GoTrue then answers with the bare user object.
   */
  async signUpEmail(args: {
    email: string;
    password: string;
    metadata: Record<string, unknown>;
  }): Promise<{ userId: string; sessionToken: string | null }> {
    let result: Awaited<ReturnType<Auth["api"]["signUpEmail"]>>;
    try {
      result = await this.auth.api.signUpEmail({
        body: { email: args.email, password: args.password, name: "" },
      });
    } catch (err) {
      throw mapAuthError(err);
    }

    await this.stampGotrueColumns(result.user.id, {
      metadata: args.metadata,
      provider: "email",
      signedIn: Boolean(result.token),
    });

    return { userId: result.user.id, sessionToken: result.token ?? null };
  }

  /** Creates a phone-only user, with or without a password. */
  async createPhoneUser(args: { phone: string; password?: string }): Promise<{ id: string }> {
    const phone = normalizePhone(args.phone);
    const ctx = await this.auth.$context;
    const created = await ctx.internalAdapter.createUser({
      email: syntheticPhoneEmail(phone),
      name: "",
      emailVerified: false,
    });

    await this.users.update(created.id, {
      phone,
      appMetadata: JSON.stringify({ provider: "phone", providers: ["phone"] }),
      updatedAt: new Date(),
    });

    if (args.password) {
      await ctx.internalAdapter.linkAccount({
        userId: created.id,
        providerId: "credential",
        accountId: created.id,
        password: await ctx.password.hash(args.password),
      });
    }

    return created;
  }

  /**
   * Creates a passwordless user. `signInWithOtp` on an unknown address does
   * this unless the caller passed `create_user: false`.
   */
  async createPasswordlessUser(email: string): Promise<{ id: string }> {
    const ctx = await this.auth.$context;
    const created = await ctx.internalAdapter.createUser({
      email: email.toLowerCase(),
      name: "",
      emailVerified: false,
    });
    await this.users.update(created.id, {
      appMetadata: JSON.stringify({ provider: "email", providers: ["email"] }),
      updatedAt: new Date(),
    });
    return created;
  }

  /** Unlinks a provider identity, refusing to strand the account. */
  async unlinkIdentity(userId: string, identityId: string): Promise<void> {
    const ctx = await this.auth.$context;
    const accounts = await ctx.internalAdapter.findAccounts(userId);
    const target = accounts.find((a) => a.id === identityId);
    if (!target) {
      throw errors.notFound("identity_not_found", "Identity not found");
    }

    // Removing the last way to sign in would strand the account.
    const remaining = accounts.filter((a) => a.id !== identityId);
    if (remaining.length === 0) {
      throw errors.unprocessable(
        "single_identity_not_deletable",
        "User must have at least one identity after unlinking",
      );
    }

    await ctx.internalAdapter.deleteAccount(identityId);
  }
}
