import { eq } from "drizzle-orm";
import { Hono } from "hono";

import { BASE_PATH, createAuth, createDb, type Auth, type Db } from "../auth";
import { resolveConfig } from "../lib/config";
import type { Env } from "../env";
import {
  account as accountTable,
  session as sessionTable,
  user as userTable,
} from "../db/schema";
import { bearerFrom, verifyAccessToken, type AccessTokenClaims } from "../lib/jwt";
import { errors, GotrueError } from "./errors";
import {
  consumeOtp,
  createPasswordlessUser,
  createPhoneUser,
  findUserByEmail,
  findUserByPhone,
  isOtpType,
  issueOtp,
  type OtpType,
} from "./otp";
import { isValidPhone, normalizePhone } from "../lib/sms";
import {
  attachAuthCode,
  exchangeAuthCode,
  isSocialProvider,
  loadFlow,
  markConsumed,
  providerAuthorizeUrl,
  providerEnabled,
  startFlow,
} from "./oauth";
import {
  createChallenge,
  deleteFactor,
  enrollTotp,
  listFactors,
  loadFactor,
  toGotrueFactor,
  verifyChallenge,
} from "./mfa";
import { enforceRateLimit } from "../lib/ratelimit";
import {
  issueSession,
  revokeSession,
  revokeUserSessions,
  rotateSession,
  startSession,
} from "./session";
import { publicEmail, toGotrueUser, parseJson } from "./user";

type Vars = { auth: Auth; db: Db; cfg: Env };

/**
 * better-auth throws `APIError` with its own code vocabulary. Translate the
 * cases GoTrue clients branch on; anything unmapped becomes a generic 400 so
 * the shim never leaks better-auth's wording as if it were GoTrue's.
 */
function mapAuthError(err: unknown, opts?: { oauth?: boolean }): GotrueError {
  if (err instanceof GotrueError) return err;

  const body = (err as { body?: { code?: string; message?: string } })?.body;
  const code = body?.code ?? "";
  const oauth = opts?.oauth ?? false;

  switch (code) {
    case "USER_ALREADY_EXISTS":
      return new GotrueError(422, "user_already_exists", "User already registered");
    case "INVALID_EMAIL_OR_PASSWORD":
    case "INVALID_EMAIL":
    case "INVALID_PASSWORD":
      return oauth
        ? errors.invalidGrant("Invalid login credentials")
        : new GotrueError(400, "invalid_credentials", "Invalid login credentials");
    case "EMAIL_NOT_VERIFIED":
      return new GotrueError(400, "email_not_confirmed", "Email not confirmed");
    case "PASSWORD_TOO_SHORT":
      return new GotrueError(
        422,
        "weak_password",
        "Password should be at least 6 characters",
      );
    default:
      return new GotrueError(400, "validation_failed", body?.message ?? "Invalid request");
  }
}

/**
 * Applies the GoTrue-only columns better-auth does not manage. These are
 * marked `input: false` in the auth config, so they are written here directly.
 */
async function stampGotrueColumns(
  db: Db,
  env: Env,
  userId: string,
  opts: {
    metadata?: Record<string, unknown>;
    provider?: string;
    signedIn?: boolean;
    skipEmailConfirm?: boolean;
  },
): Promise<void> {
  const now = new Date();
  const patch: Partial<typeof userTable.$inferInsert> = { updatedAt: now };

  if (opts.metadata) patch.userMetadata = JSON.stringify(opts.metadata);
  if (opts.provider) {
    patch.appMetadata = JSON.stringify({ provider: opts.provider, providers: [opts.provider] });
  }
  if (opts.signedIn) patch.lastSignInAt = now;
  if (env.MAILER_AUTOCONFIRM === "true" && !opts.skipEmailConfirm) patch.emailConfirmedAt = now;

  await db.update(userTable).set(patch).where(eq(userTable.id, userId));
}

/**
 * Sets a password for a user identified only by a valid access token — the
 * shape both `updateUser({password})` and the post-recovery reset need.
 *
 * better-auth's own change-password endpoint demands the current password,
 * which a recovery flow by definition cannot supply, so this writes the
 * credential account directly using better-auth's configured hasher.
 */
async function setPassword(
  auth: Auth,
  env: Env,
  userId: string,
  password: string,
): Promise<void> {
  const minLength = 6;
  if (password.length < minLength) {
    throw new GotrueError(
      422,
      "weak_password",
      `Password should be at least ${minLength} characters`,
    );
  }

  const ctx = await auth.$context;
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

async function loadUser(db: Db, id: string) {
  const row = await db.query.user.findFirst({ where: eq(userTable.id, id) });
  if (!row) throw errors.notFound("user_not_found", "User not found");
  return row;
}

/**
 * Enforces SECURITY_UPDATE_PASSWORD_REQUIRE_REAUTHENTICATION: changing the
 * password on a session older than 24 hours requires a nonce issued by
 * GET /reauthenticate. A recent sign-in is proof enough of identity — the
 * same rule (and the same error shapes) as GoTrue's UserUpdate.
 */
async function requireReauthentication(
  db: Db,
  env: Env,
  claims: AccessTokenClaims,
  current: Awaited<ReturnType<typeof loadUser>>,
  nonce: string | undefined,
): Promise<void> {
  if (env.SECURITY_UPDATE_PASSWORD_REQUIRE_REAUTHENTICATION !== "true") return;

  const sessionRow = claims.session_id
    ? await db.query.session.findFirst({ where: eq(sessionTable.id, claims.session_id) })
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
    await consumeOtp(db, {
      type: "reauthentication",
      token: nonce,
      identifier,
      channel: email ? "email" : "sms",
    });
  } catch {
    throw invalidNonce();
  }
}

/** Builds the user payload, including linked identities and enrolled factors. */
async function userResponse(db: Db, id: string) {
  const row = await loadUser(db, id);
  const accounts = await db.query.account.findMany({ where: eq(accountTable.userId, id) });
  const factors = await listFactors(db, id);
  return {
    ...toGotrueUser(row, accounts),
    factors: factors.map(toGotrueFactor),
  };
}

/** Resolves the caller from the `Authorization: Bearer <access token>` header. */
async function requireClaims(auth: Auth, header: string | undefined) {
  const token = bearerFrom(header);
  if (!token) throw errors.unauthorized("no_authorization", "This endpoint requires a Bearer token");
  return verifyAccessToken(auth, token);
}

/**
 * Guards factor management (enrol/unenrol). Once a user has a verified factor,
 * changing their factors requires an aal2 session — a stolen aal1 token must
 * not be able to strip a victim's second factor. A user with no verified
 * factor yet cannot have stepped up, so enrolling their first is allowed at
 * aal1. Mirrors GoTrue's SECURITY_ENFORCE_AAL policy for factor endpoints.
 */
async function requireAal2ForFactorChange(
  db: Db,
  claims: AccessTokenClaims,
): Promise<void> {
  const factors = await listFactors(db, claims.sub);
  const hasVerified = factors.some((f) => f.status === "verified");
  if (hasVerified && claims.aal !== "aal2") {
    throw errors.forbidden(
      "insufficient_aal",
      "AAL2 session required to manage factors",
    );
  }
}

/**
 * GoTrue's default is 30 emails per hour. Limiting per address stops one
 * account being mail-bombed; limiting per client address stops one caller
 * spraying many addresses. Both must pass.
 */
const EMAIL_RULE = { windowSeconds: 3600, max: 30 } as const;

async function limitEmailSend(db: Db, c: { req: { header(name: string): string | undefined } }, address: string) {
  const clientIp = c.req.header("cf-connecting-ip") ?? "unknown";
  const message = "For security purposes, you can only request this after some time.";
  await enforceRateLimit(db, `email:addr:${address.toLowerCase()}`, EMAIL_RULE, message);
  await enforceRateLimit(db, `email:ip:${clientIp}`, EMAIL_RULE, message);
}

/**
 * Credential-verification limit: password sign-in, OTP/token verification and
 * MFA code checks. Bounds online brute force (guessing a password, a 6-digit
 * OTP, or a TOTP code) without blocking a user who simply mistypes a few times.
 */
const VERIFY_RULE = { windowSeconds: 300, max: 10 } as const;

function clientIp(c: { req: { header(name: string): string | undefined } }): string {
  return c.req.header("cf-connecting-ip") ?? "unknown";
}

/**
 * Throttles a verification attempt on both the target identity and the caller
 * IP, so neither one account nor one source can be hammered. `scope` keeps the
 * counters for different attempt kinds (signin/otp/mfa) from colliding.
 */
async function limitVerify(
  db: Db,
  c: { req: { header(name: string): string | undefined } },
  scope: string,
  identity: string,
): Promise<void> {
  const message = "For security purposes, you can only request this after some time.";
  await enforceRateLimit(db, `${scope}:id:${identity.toLowerCase()}`, VERIFY_RULE, message);
  await enforceRateLimit(db, `${scope}:ip:${clientIp(c)}`, VERIFY_RULE, message);
}

/** SMS costs money per message, so the ceiling is lower than for email. */
const SMS_RULE = { windowSeconds: 3600, max: 10 } as const;

async function limitSmsSend(
  db: Db,
  c: { req: { header(name: string): string | undefined } },
  phone: string,
) {
  const clientIp = c.req.header("cf-connecting-ip") ?? "unknown";
  const message = "For security purposes, you can only request this after some time.";
  await enforceRateLimit(db, `sms:num:${normalizePhone(phone)}`, SMS_RULE, message);
  await enforceRateLimit(db, `sms:ip:${clientIp}`, SMS_RULE, message);
}

/**
 * Password sign-in for a phone-only account.
 *
 * better-auth's signInEmail is keyed on the email address, and a phone user's
 * stored address is synthetic, so the credential is checked directly and the
 * session started the same way the magic-link path does.
 */
async function signInWithPhone(
  auth: Auth,
  db: Db,
  args: { phone: string; password: string },
): Promise<string> {
  const invalid = () => errors.invalidGrant("Invalid login credentials");

  const target = await findUserByPhone(db, args.phone);
  if (!target) throw invalid();

  const ctx = await auth.$context;
  const accounts = await ctx.internalAdapter.findAccounts(target.id);
  const credential = accounts.find((a) => a.providerId === "credential");
  if (!credential?.password) throw invalid();

  const ok = await ctx.password.verify({ hash: credential.password, password: args.password });
  if (!ok) throw invalid();

  if (!target.phoneConfirmedAt) {
    throw new GotrueError(400, "phone_not_confirmed", "Phone not confirmed");
  }

  return startSession(auth, target.id);
}

/**
 * Resolves `redirect_to` against the allowed set, falling back to SITE_URL.
 *
 * This is the single most dangerous parameter in the OAuth flow: whatever it
 * names is where the session tokens are delivered. An unvalidated value hands
 * any caller a working account takeover, so anything not explicitly allowed is
 * replaced rather than rejected — GoTrue behaves the same way.
 */
function resolveRedirect(env: Env, requested: string | undefined): string {
  const fallback = env.SITE_URL ?? env.GOTRUE_URL;
  if (!requested) return fallback;

  let target: URL;
  try {
    target = new URL(requested);
  } catch {
    return fallback;
  }

  const allowed = [env.SITE_URL, env.GOTRUE_URL, ...(env.ADDITIONAL_REDIRECT_URLS ?? "")
    .split(",")
    .map((s: string) => s.trim())
    .filter(Boolean)];

  for (const entry of allowed) {
    if (!entry) continue;
    let base: URL;
    try {
      base = new URL(entry);
    } catch {
      continue;
    }
    // Compare origins, not prefixes: a string prefix check would let
    // https://site.example.com.attacker.test through.
    if (base.origin === target.origin) return target.toString();
  }

  return fallback;
}

export const gotrue = new Hono<{ Bindings: Env; Variables: Vars }>();

gotrue.use("*", async (c, next) => {
  const db = createDb(c.env);
  // Effective config: deployment env with `config` overrides applied. Handlers
  // read c.var.cfg (never c.env) so a panel change takes effect without a
  // redeploy. The app-level middleware in src/index.ts resolves this once for
  // the whole /auth/v1 surface; reuse it, resolving only if mounted alone.
  const cfg = c.get("cfg") ?? (await resolveConfig(c.env, db));
  c.set("db", db);
  c.set("cfg", cfg);
  c.set("auth", c.get("auth") ?? createAuth(cfg));
  await next();
});

/**
 * POST /signup
 *
 * A body without email/phone is how auth-js signals `signInAnonymously()`;
 * that path lands in phase 3 and is rejected explicitly until then.
 */
gotrue.post("/signup", async (c) => {
  const auth = c.var.auth;
  const db = c.var.db;
  const body = await c.req.json<{
    email?: string;
    phone?: string;
    password?: string;
    data?: Record<string, unknown>;
  }>().catch(() => ({}) as Record<string, never>);

  if (c.var.cfg.DISABLE_SIGNUP === "true") {
    throw errors.unprocessable("signup_disabled", "Signups not allowed for this instance");
  }

  // auth-js has no dedicated anonymous endpoint: `signInAnonymously()` posts
  // to /signup with neither an email nor a phone, and the server infers it.
  if (!body.email && !body.phone) {
    if (c.var.cfg.ENABLE_ANONYMOUS !== "true") {
      throw errors.unprocessable("anonymous_provider_disabled", "Anonymous sign-ins are disabled");
    }

    let anon: Awaited<ReturnType<typeof auth.api.signInAnonymous>>;
    try {
      anon = await auth.api.signInAnonymous();
    } catch (err) {
      throw mapAuthError(err);
    }
    if (!anon?.token) throw errors.internal("Failed to create anonymous user");

    await stampGotrueColumns(db, c.var.cfg, anon.user.id, {
      metadata: body.data ?? {},
      provider: "anonymous",
      signedIn: true,
      // An anonymous user has no email to confirm, so it must not inherit the
      // instance-wide autoconfirm stamp.
      skipEmailConfirm: true,
    });

    return c.json(await issueSession(auth, db, c.var.cfg, anon.token));
  }

  if (body.phone) {
    if (c.var.cfg.ENABLE_PHONE !== "true") {
      throw errors.unprocessable("phone_provider_disabled", "Phone signups are not enabled");
    }
    if (!isValidPhone(body.phone)) {
      throw errors.unprocessable("validation_failed", "Invalid phone number format");
    }

    const phone = normalizePhone(body.phone);
    const existingPhone = await findUserByPhone(db, phone);
    if (existingPhone) {
      throw errors.unprocessable("phone_exists", "User already registered");
    }

    await limitSmsSend(db, c, phone);
    const createdPhone = await createPhoneUser(auth, db, { phone, password: body.password });

    if (body.data) {
      await db
        .update(userTable)
        .set({ userMetadata: JSON.stringify(body.data), updatedAt: new Date() })
        .where(eq(userTable.id, createdPhone.id));
    }

    // A number is not confirmed until a code sent to it comes back, so the
    // response carries the user but no session.
    await issueOtp(db, c.var.cfg, {
      userId: createdPhone.id,
      identifier: phone,
      type: "signup",
      channel: "sms",
    });
    return c.json(await userResponse(db, createdPhone.id));
  }
  if (!body.password) {
    throw errors.unprocessable("validation_failed", "Signup requires a valid password");
  }

  let result: Awaited<ReturnType<typeof auth.api.signUpEmail>>;
  try {
    result = await auth.api.signUpEmail({
      body: { email: body.email!, password: body.password, name: "" },
    });
  } catch (err) {
    throw mapAuthError(err);
  }

  await stampGotrueColumns(db, c.var.cfg, result.user.id, {
    metadata: body.data ?? {},
    provider: "email",
    signedIn: Boolean(result.token),
  });

  // With email confirmation required, GoTrue answers with the bare user
  // object and no session; auth-js treats `session: null` as "check inbox".
  if (!result.token) {
    return c.json(await userResponse(db, result.user.id));
  }

  return c.json(await issueSession(auth, db, c.var.cfg, result.token));
});

/**
 * POST /token?grant_type=...
 *
 * OAuth2-shaped endpoint: errors use the `{error, error_description}` envelope.
 */
gotrue.post("/token", async (c) => {
  const auth = c.var.auth;
  const db = c.var.db;
  const grantType = c.req.query("grant_type");
  const body = await c.req
    .json<Record<string, string | undefined>>()
    .catch(() => ({}) as Record<string, string | undefined>);

  if (grantType === "password") {
    if (!body.password) throw errors.invalidGrant("Invalid login credentials");

    if (body.phone) {
      if (c.var.cfg.ENABLE_PHONE !== "true") {
        throw errors.invalidGrant("Invalid login credentials");
      }
      await limitVerify(db, c, "signin", normalizePhone(body.phone));
      const sessionToken = await signInWithPhone(auth, db, {
        phone: body.phone,
        password: body.password,
      });
      await db
        .update(userTable)
        .set({ lastSignInAt: new Date() })
        .where(eq(userTable.phone, normalizePhone(body.phone)));
      return c.json(await issueSession(auth, db, c.var.cfg, sessionToken));
    }

    if (!body.email) throw errors.invalidGrant("Invalid login credentials");

    await limitVerify(db, c, "signin", body.email);

    let result: Awaited<ReturnType<typeof auth.api.signInEmail>>;
    try {
      result = await auth.api.signInEmail({
        body: { email: body.email, password: body.password },
      });
    } catch (err) {
      throw mapAuthError(err, { oauth: true });
    }
    if (!result.token) throw errors.invalidGrant("Invalid login credentials");

    await db
      .update(userTable)
      .set({ lastSignInAt: new Date() })
      .where(eq(userTable.id, result.user.id));

    return c.json(await issueSession(auth, db, c.var.cfg, result.token));
  }

  if (grantType === "pkce") {
    if (!body.auth_code) throw errors.invalidGrant("invalid flow state, no valid flow state found");

    const { sessionId } = await exchangeAuthCode(db, {
      authCode: body.auth_code,
      codeVerifier: body.code_verifier,
    });
    const sessionRow = await db.query.session.findFirst({
      where: eq(sessionTable.id, sessionId),
    });
    if (!sessionRow) throw errors.invalidGrant("invalid flow state, no valid flow state found");

    return c.json(await issueSession(auth, db, c.var.cfg, sessionRow.token));
  }

  if (grantType === "refresh_token") {
    if (!body.refresh_token) {
      throw errors.invalidGrant("Invalid Refresh Token: Refresh Token Not Found");
    }
    return c.json(await rotateSession(auth, db, c.var.cfg, body.refresh_token));
  }

  // grant_type=id_token — `signInWithIdToken()`: a native SDK (Google One
  // Tap, Sign in with Google on Android/iOS) hands the app an ID token, and
  // the app trades it here for a session. Verification (issuer, audience,
  // signature against the provider's JWKS, nonce) is better-auth's.
  if (grantType === "id_token") {
    if (!body.id_token) throw errors.invalidRequest("id_token required");
    const provider = body.provider;
    if (!provider) throw errors.invalidRequest("provider or client_id and issuer required");
    if (!isSocialProvider(provider)) {
      // GoTrue routes unknown providers into its custom-OIDC path, which is
      // not offered here.
      throw errors.badRequest(
        "validation_failed",
        `Custom OIDC provider "${provider}" not allowed`,
      );
    }
    if (!providerEnabled(c.var.cfg, provider)) {
      throw errors.badRequest("provider_disabled", `Provider (${provider}) is not enabled`);
    }

    let result: Awaited<ReturnType<typeof auth.api.signInSocial>>;
    try {
      result = await auth.api.signInSocial({
        body: {
          provider,
          idToken: {
            token: body.id_token,
            accessToken: body.access_token,
            nonce: body.nonce,
          },
        },
      });
    } catch (err) {
      const code = (err as { body?: { code?: string } })?.body?.code ?? "";
      if (code === "ID_TOKEN_NOT_SUPPORTED" || code === "PROVIDER_NOT_FOUND") {
        throw errors.badRequest(
          "validation_failed",
          `Custom OIDC provider "${provider}" not allowed`,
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

    await db
      .update(userTable)
      .set({
        lastSignInAt: new Date(),
        appMetadata: JSON.stringify({ provider, providers: [provider] }),
        updatedAt: new Date(),
      })
      .where(eq(userTable.id, result.user.id));

    return c.json(await issueSession(auth, db, c.var.cfg, result.token));
  }

  throw errors.unsupportedGrantType(`unsupported grant type: ${grantType ?? ""}`);
});

/** GET /user — returns the caller's profile. */
gotrue.get("/user", async (c) => {
  const claims = await requireClaims(c.var.auth, c.req.header("authorization"));
  return c.json(await userResponse(c.var.db, claims.sub));
});

/** PUT /user — updates email, password, or `user_metadata`. */
gotrue.put("/user", async (c) => {
  const auth = c.var.auth;
  const db = c.var.db;
  const claims = await requireClaims(auth, c.req.header("authorization"));
  const body = await c.req.json<{
    email?: string;
    phone?: string;
    password?: string;
    nonce?: string;
    data?: Record<string, unknown>;
  }>().catch(() => ({}) as Record<string, never>);

  const current = await loadUser(db, claims.sub);

  if (body.password) {
    await requireReauthentication(db, c.var.cfg, claims, current, body.nonce);
    await setPassword(auth, c.var.cfg, claims.sub, body.password);
  }

  if (body.email && body.email.toLowerCase() !== current.email.toLowerCase()) {
    const nextEmail = body.email.toLowerCase();

    const taken = await findUserByEmail(db, nextEmail);
    if (taken) {
      throw errors.unprocessable("email_exists", "A user with this email address already exists");
    }

    await enforceRateLimit(
      db,
      `email_change:${claims.sub}`,
      { windowSeconds: 3600, max: 5 },
      "For security purposes, you can only request this after some time.",
    );

    // The address is not switched here: it is parked until a token sent to it
    // is verified, so a mistyped address cannot lock the account out.
    await db
      .update(userTable)
      .set({ emailChange: nextEmail, updatedAt: new Date() })
      .where(eq(userTable.id, claims.sub));

    await issueOtp(db, c.var.cfg, {
      userId: claims.sub,
      identifier: nextEmail,
      type: "email_change",
    });
  }

  if (body.phone && normalizePhone(body.phone) !== (current.phone ?? "")) {
    if (c.var.cfg.ENABLE_PHONE !== "true") {
      throw errors.unprocessable("phone_provider_disabled", "Phone sign-ins are not enabled");
    }
    if (!isValidPhone(body.phone)) {
      throw errors.unprocessable("validation_failed", "Invalid phone number format");
    }

    const nextPhone = normalizePhone(body.phone);
    const taken = await findUserByPhone(db, nextPhone);
    if (taken) {
      throw errors.unprocessable("phone_exists", "User already registered");
    }

    await limitSmsSend(db, c, nextPhone);

    // Parked, not applied — same reasoning as the email change above.
    await db
      .update(userTable)
      .set({ phoneChange: nextPhone, updatedAt: new Date() })
      .where(eq(userTable.id, claims.sub));

    await issueOtp(db, c.var.cfg, {
      userId: claims.sub,
      identifier: nextPhone,
      type: "phone_change",
      channel: "sms",
    });
  }

  if (body.data) {
    const merged = { ...parseJson(current.userMetadata), ...body.data };
    await db
      .update(userTable)
      .set({ userMetadata: JSON.stringify(merged), updatedAt: new Date() })
      .where(eq(userTable.id, claims.sub));
  }

  return c.json(await userResponse(db, claims.sub));
});

/**
 * GET /reauthenticate — sends a nonce to the user's email (or phone for
 * phone-only accounts). `updateUser({password, nonce})` presents it back
 * through PUT /user when secure password change is enabled.
 */
gotrue.get("/reauthenticate", async (c) => {
  const db = c.var.db;
  const claims = await requireClaims(c.var.auth, c.req.header("authorization"));
  const current = await loadUser(db, claims.sub);

  const email = publicEmail(current);
  const phone = current.phone ?? "";

  if (!email && !phone) {
    throw errors.badRequest(
      "validation_failed",
      "Reauthentication requires the user to have an email or a phone number",
    );
  }

  if (email) {
    if (!current.emailConfirmedAt) {
      throw errors.unprocessable("email_not_confirmed", "Please verify your email first.");
    }
    await limitEmailSend(db, c, email);
    await issueOtp(db, c.var.cfg, {
      userId: current.id,
      identifier: email,
      type: "reauthentication",
    });
    return c.json({});
  }

  if (!current.phoneConfirmedAt) {
    throw errors.unprocessable("phone_not_confirmed", "Please verify your phone first.");
  }
  await limitSmsSend(db, c, phone);
  await issueOtp(db, c.var.cfg, {
    userId: current.id,
    identifier: phone,
    type: "reauthentication",
    channel: "sms",
  });
  // Phone delivery reports a message id, like the other SMS-sending endpoints.
  return c.json({ message_id: crypto.randomUUID() });
});

/**
 * POST /otp — magic link / email OTP.
 *
 * Always answers 200 with an empty body, whether or not the address exists,
 * so the endpoint cannot be used to enumerate registered users.
 */
gotrue.post("/otp", async (c) => {
  const auth = c.var.auth;
  const db = c.var.db;
  const body = await c.req
    .json<{
      email?: string;
      phone?: string;
      create_user?: boolean;
      data?: Record<string, unknown>;
      redirect_to?: string;
    }>()
    .catch(() => ({}) as Record<string, never>);

  if (body.phone) {
    if (c.var.cfg.ENABLE_PHONE !== "true") {
      throw errors.unprocessable("phone_provider_disabled", "Phone sign-ins are not enabled");
    }
    if (!isValidPhone(body.phone)) {
      throw errors.unprocessable("validation_failed", "Invalid phone number format");
    }

    const phone = normalizePhone(body.phone);
    await limitSmsSend(db, c, phone);

    const known = await findUserByPhone(db, phone);
    if (!known && body.create_user === false) return c.json({});
    if (!known && c.var.cfg.DISABLE_SIGNUP === "true") return c.json({});

    const target = known ?? (await createPhoneUser(auth, db, { phone }));
    if (body.data) {
      const merged = { ...(known ? parseJson(known.userMetadata) : {}), ...body.data };
      await db
        .update(userTable)
        .set({ userMetadata: JSON.stringify(merged), updatedAt: new Date() })
        .where(eq(userTable.id, target.id));
    }

    await issueOtp(db, c.var.cfg, {
      userId: target.id,
      identifier: phone,
      type: known ? "sms" : "signup",
      channel: "sms",
    });
    // GoTrue answers phone OTP requests with a message id rather than {}.
    return c.json({ message_id: crypto.randomUUID() });
  }
  if (!body.email) {
    throw errors.unprocessable("validation_failed", "An email address is required");
  }

  const email = body.email.toLowerCase();
  await limitEmailSend(db, c, email);

  const existing = await findUserByEmail(db, email);
  const shouldCreate = body.create_user !== false;

  if (!existing && !shouldCreate) return c.json({});
  if (c.var.cfg.DISABLE_SIGNUP === "true" && !existing) return c.json({});

  let userId: string;
  let type: OtpType;
  if (existing) {
    userId = existing.id;
    type = "magiclink";
  } else {
    const created = await createPasswordlessUser(auth, db, email);
    userId = created.id;
    type = "signup";
  }

  if (body.data) {
    const current = existing ? parseJson(existing.userMetadata) : {};
    await db
      .update(userTable)
      .set({ userMetadata: JSON.stringify({ ...current, ...body.data }), updatedAt: new Date() })
      .where(eq(userTable.id, userId));
  }

  await issueOtp(db, c.var.cfg, {
    userId,
    identifier: email,
    type,
    redirectTo: resolveRedirect(c.var.cfg, body.redirect_to),
  });
  return c.json({});
});

/** POST /recover — password reset email. Empty 200 regardless, as above. */
gotrue.post("/recover", async (c) => {
  const body = await c.req
    .json<{ email?: string; redirect_to?: string }>()
    .catch(() => ({}) as Record<string, never>);
  if (!body.email) {
    throw errors.unprocessable("validation_failed", "An email address is required");
  }

  await limitEmailSend(c.var.db, c, body.email);

  const existing = await findUserByEmail(c.var.db, body.email);
  if (existing) {
    await issueOtp(c.var.db, c.var.cfg, {
      userId: existing.id,
      identifier: body.email,
      type: "recovery",
      redirectTo: resolveRedirect(c.var.cfg, body.redirect_to),
    });
  }
  return c.json({});
});

/** POST /resend — reissues a token of the requested type. */
gotrue.post("/resend", async (c) => {
  const body = await c.req
    .json<{ email?: string; type?: string; redirect_to?: string }>()
    .catch(() => ({}) as Record<string, never>);
  if (!body.email) {
    throw errors.unprocessable("validation_failed", "An email address is required");
  }
  if (!isOtpType(body.type)) {
    throw errors.unprocessable("validation_failed", "Invalid type");
  }

  await limitEmailSend(c.var.db, c, body.email);

  const existing = await findUserByEmail(c.var.db, body.email);
  if (existing) {
    await issueOtp(c.var.db, c.var.cfg, {
      userId: existing.id,
      identifier: body.email,
      type: body.type,
      redirectTo: resolveRedirect(c.var.cfg, body.redirect_to),
    });
  }
  return c.json({});
});

/**
 * Consumes a token and returns the resulting session. Shared by POST and GET
 * /verify, which differ only in how the result is delivered.
 */
async function verifyAndStart(
  auth: Auth,
  db: Db,
  env: Env,
  args: {
    type: OtpType;
    token?: string;
    tokenHash?: string;
    identifier?: string;
    channel?: "email" | "sms";
  },
) {
  const row = await consumeOtp(db, args);

  if (row.channel === "sms") {
    // Confirm the number the code actually reached, and apply a pending
    // phone change only if it is still the one parked on the account.
    const target = await loadUser(db, row.userId);
    const patch: Partial<typeof userTable.$inferInsert> = {
      phoneConfirmedAt: new Date(),
      lastSignInAt: new Date(),
      updatedAt: new Date(),
    };

    if (row.type === "phone_change") {
      if (target.phoneChange !== row.identifier) {
        throw errors.forbidden("otp_expired", "Token is invalid or has expired");
      }
      const taken = await findUserByPhone(db, row.identifier);
      if (taken && taken.id !== row.userId) {
        throw errors.unprocessable("phone_exists", "User already registered");
      }
      patch.phone = row.identifier;
      patch.phoneChange = null;
    }

    await db.update(userTable).set(patch).where(eq(userTable.id, row.userId));
    const sessionToken = await startSession(auth, row.userId);
    return { session: await issueSession(auth, db, env, sessionToken), row };
  }

  if (row.type === "email_change") {
    const target = await loadUser(db, row.userId);
    // Only apply the address that is still parked on the account; a stale
    // token must not resurrect an address the user has since changed again.
    if (target.emailChange && target.emailChange === row.identifier) {
      const taken = await findUserByEmail(db, row.identifier);
      if (taken && taken.id !== row.userId) {
        throw errors.unprocessable("email_exists", "A user with this email address already exists");
      }
      await db
        .update(userTable)
        .set({
          email: row.identifier,
          emailChange: null,
          emailVerified: true,
          emailConfirmedAt: new Date(),
          updatedAt: new Date(),
        })
        .where(eq(userTable.id, row.userId));
    }
  }

  // Verifying a link proves control of the address, so confirm it here rather
  // than relying on the instance-wide autoconfirm setting.
  if (row.type !== "recovery" && row.type !== "email_change") {
    await db
      .update(userTable)
      .set({ emailVerified: true, emailConfirmedAt: new Date(), updatedAt: new Date() })
      .where(eq(userTable.id, row.userId));
  }
  await db
    .update(userTable)
    .set({ lastSignInAt: new Date() })
    .where(eq(userTable.id, row.userId));

  const sessionToken = await startSession(auth, row.userId);
  return { session: await issueSession(auth, db, env, sessionToken), row };
}

/** POST /verify — exchanges a code or token hash for a session. */
gotrue.post("/verify", async (c) => {
  const body = await c.req
    .json<{
      type?: string;
      token?: string;
      token_hash?: string;
      email?: string;
      phone?: string;
    }>()
    .catch(() => ({}) as Record<string, never>);

  if (!isOtpType(body.type)) {
    throw errors.unprocessable("validation_failed", "Invalid type");
  }

  // A typed 6-digit code is guessable, so cap attempts. The token_hash path
  // carries a long secret and needs no throttle, but limiting uniformly keeps
  // the branch simple and costs a legitimate caller nothing.
  await limitVerify(c.var.db, c, "otp", body.email || body.phone || clientIp(c));

  const usesPhone = Boolean(body.phone) || body.type === "sms" || body.type === "phone_change";
  const { session } = await verifyAndStart(c.var.auth, c.var.db, c.var.cfg, {
    type: body.type,
    token: body.token,
    tokenHash: body.token_hash,
    identifier: usesPhone ? body.phone : body.email,
    channel: usesPhone ? "sms" : "email",
  });
  return c.json(session);
});

/**
 * GET /verify — the target of the emailed link.
 *
 * Tokens are returned in the URL fragment, matching GoTrue's implicit flow:
 * fragments are not sent to the server, so the redirect target's host never
 * sees them in its logs.
 */
gotrue.get("/verify", async (c) => {
  const type = c.req.query("type");
  const token = c.req.query("token");
  if (!isOtpType(type)) {
    throw errors.unprocessable("validation_failed", "Invalid type");
  }
  if (!token) {
    throw errors.unprocessable("validation_failed", "A token is required");
  }

  // The emailed link carries a long token_hash, but throttle by IP anyway so
  // the endpoint cannot be used as an oracle at volume.
  await limitVerify(c.var.db, c, "otp", clientIp(c));

  const redirectTo = resolveRedirect(c.var.cfg, c.req.query("redirect_to"));

  try {
    // The emailed link carries the hash itself, not the typed code.
    const { session } = await verifyAndStart(c.var.auth, c.var.db, c.var.cfg, {
      type,
      tokenHash: token,
    });
    const fragment = new URLSearchParams({
      access_token: session.access_token,
      expires_in: String(session.expires_in),
      expires_at: String(session.expires_at),
      refresh_token: session.refresh_token,
      token_type: "bearer",
      type,
    });
    return c.redirect(`${redirectTo}#${fragment.toString()}`, 302);
  } catch (err) {
    const mapped = err instanceof GotrueError ? err : errors.internal("Verification failed");
    const fragment = new URLSearchParams({
      error: mapped.errorCode,
      error_code: mapped.errorCode,
      error_description: mapped.message,
    });
    return c.redirect(`${redirectTo}#${fragment.toString()}`, 302);
  }
});

/**
 * GET /authorize — starts an OAuth sign-in.
 *
 * `redirect_to` is checked against SITE_URL: an unchecked value here is an
 * open redirect, and worse, it is where the session tokens get delivered.
 */
gotrue.get("/authorize", async (c) => {
  const provider = c.req.query("provider");
  if (!isSocialProvider(provider)) {
    throw errors.badRequest("validation_failed", `Unsupported provider: ${provider ?? ""}`);
  }
  if (!providerEnabled(c.var.cfg, provider)) {
    throw errors.badRequest(
      "provider_disabled",
      `Provider ${provider} is not enabled on this instance`,
    );
  }

  const redirectTo = resolveRedirect(c.var.cfg, c.req.query("redirect_to"));
  const flowId = await startFlow(c.var.db, {
    provider,
    redirectTo,
    codeChallenge: c.req.query("code_challenge"),
    codeChallengeMethod: c.req.query("code_challenge_method"),
  });

  const callback = `${c.var.cfg.GOTRUE_URL}${BASE_PATH}/callback?flow=${flowId}`;
  const scopes = c.req.query("scopes")?.split(/[\s,]+/).filter(Boolean);

  const url = await providerAuthorizeUrl(c.var.auth, {
    provider,
    callbackURL: callback,
    errorCallbackURL: callback,
    scopes,
  });
  return c.redirect(url, 302);
});

/**
 * GET /callback — where better-auth lands the browser once the provider round
 * trip is done, with its session cookie set.
 *
 * Delivery depends on what the client asked for at /authorize: a PKCE client
 * gets `?code=`, everything else gets tokens in the fragment. auth-js defaults
 * to the implicit flow, so the fragment is the common path.
 */
gotrue.get("/callback", async (c) => {
  const flowId = c.req.query("flow");
  if (!flowId) {
    throw errors.badRequest("bad_oauth_state", "Missing flow state");
  }

  const flow = await loadFlow(c.var.db, flowId);

  const providerError = c.req.query("error") ?? c.req.query("error_description");
  if (providerError) {
    await markConsumed(c.var.db, flowId);
    return c.redirect(
      `${flow.redirectTo}#${new URLSearchParams({
        error: "server_error",
        error_description: providerError,
      })}`,
      302,
    );
  }

  // better-auth signs the user in by setting its session cookie on this
  // redirect, so the session is read back from the incoming request.
  const resolved = await c.var.auth.api.getSession({ headers: c.req.raw.headers });
  if (!resolved?.session) {
    await markConsumed(c.var.db, flowId);
    return c.redirect(
      `${flow.redirectTo}#${new URLSearchParams({
        error: "server_error",
        error_description: "OAuth sign-in did not produce a session",
      })}`,
      302,
    );
  }

  await c.var.db
    .update(userTable)
    .set({
      lastSignInAt: new Date(),
      appMetadata: JSON.stringify({ provider: flow.provider, providers: [flow.provider] }),
      updatedAt: new Date(),
    })
    .where(eq(userTable.id, resolved.session.userId));

  if (flow.codeChallenge) {
    const authCode = await attachAuthCode(c.var.db, flowId, resolved.session.id);
    const url = new URL(flow.redirectTo);
    url.searchParams.set("code", authCode);
    return c.redirect(url.toString(), 302);
  }

  await markConsumed(c.var.db, flowId);
  const session = await issueSession(c.var.auth, c.var.db, c.var.cfg, resolved.session.token);
  const fragment = new URLSearchParams({
    access_token: session.access_token,
    expires_in: String(session.expires_in),
    expires_at: String(session.expires_at),
    refresh_token: session.refresh_token,
    token_type: "bearer",
    provider_token: "",
  });
  fragment.delete("provider_token");
  return c.redirect(`${flow.redirectTo}#${fragment.toString()}`, 302);
});

/**
 * POST /logout?scope=global|local|others
 *
 * Always 204, like GoTrue — a sign-out must not fail in a way that leaves the
 * client believing it is still signed in.
 */
gotrue.post("/logout", async (c) => {
  const claims = await requireClaims(c.var.auth, c.req.header("authorization"));
  const scope = c.req.query("scope") ?? "global";

  if (scope === "global") {
    await revokeUserSessions(c.var.db, claims.sub);
  } else if (scope === "others") {
    await revokeUserSessions(c.var.db, claims.sub, { exceptSessionId: claims.session_id });
  } else if (claims.session_id) {
    await revokeSession(c.var.db, claims.session_id);
  }

  return c.body(null, 204);
});

/** POST /factors — enrols a TOTP factor. */
gotrue.post("/factors", async (c) => {
  const claims = await requireClaims(c.var.auth, c.req.header("authorization"));
  const body = await c.req
    .json<{ friendly_name?: string; factor_type?: string; issuer?: string }>()
    .catch(() => ({}) as Record<string, never>);

  const factorType = body.factor_type ?? "totp";
  if (factorType !== "totp") {
    throw errors.unprocessable(
      "validation_failed",
      `Unsupported factor type: ${factorType}`,
    );
  }

  await requireAal2ForFactorChange(c.var.db, claims);

  const owner = await loadUser(c.var.db, claims.sub);
  const enrolled = await enrollTotp(c.var.db, c.var.cfg, {
    userId: claims.sub,
    friendlyName: body.friendly_name,
    accountLabel: owner.phone || owner.email || owner.id,
  });
  return c.json(enrolled);
});

/** POST /factors/:factorId/challenge — opens a verification window. */
gotrue.post("/factors/:factorId/challenge", async (c) => {
  const claims = await requireClaims(c.var.auth, c.req.header("authorization"));
  const factor = await loadFactor(c.var.db, claims.sub, c.req.param("factorId"));
  return c.json(await createChallenge(c.var.db, factor.id));
});

/**
 * POST /factors/:factorId/verify — checks a code and, on success, raises the
 * current session to aal2 and returns a freshly signed session.
 */
gotrue.post("/factors/:factorId/verify", async (c) => {
  const claims = await requireClaims(c.var.auth, c.req.header("authorization"));
  const body = await c.req
    .json<{ challenge_id?: string; code?: string }>()
    .catch(() => ({}) as Record<string, never>);

  if (!body.challenge_id || !body.code) {
    throw errors.unprocessable("validation_failed", "A challenge_id and code are required");
  }

  // A TOTP code is only six digits; without a cap the open challenge window
  // (five minutes) is enough to brute force it. Throttle per factor and IP.
  await limitVerify(c.var.db, c, "mfa", c.req.param("factorId"));

  const factor = await loadFactor(c.var.db, claims.sub, c.req.param("factorId"));
  await verifyChallenge(c.var.db, {
    factor,
    challengeId: body.challenge_id,
    code: body.code,
  });

  if (!claims.session_id) {
    throw errors.unauthorized("no_authorization", "This endpoint requires an active session");
  }

  await c.var.db
    .update(sessionTable)
    .set({ aal: "aal2", updatedAt: new Date() })
    .where(eq(sessionTable.id, claims.session_id));

  const sessionRow = await c.var.db.query.session.findFirst({
    where: eq(sessionTable.id, claims.session_id),
  });
  if (!sessionRow) throw errors.unauthorized("session_not_found", "Session not found");

  // A new access token is required: the old one still carries aal1, and it
  // stays valid until it expires.
  return c.json(await issueSession(c.var.auth, c.var.db, c.var.cfg, sessionRow.token));
});

/** DELETE /factors/:factorId — unenrols a factor. */
gotrue.delete("/factors/:factorId", async (c) => {
  const claims = await requireClaims(c.var.auth, c.req.header("authorization"));
  const factor = await loadFactor(c.var.db, claims.sub, c.req.param("factorId"));
  await requireAal2ForFactorChange(c.var.db, claims);
  await deleteFactor(c.var.db, factor.id);
  return c.json({ id: factor.id });
});

/**
 * GET /user/identities/authorize — links another provider to the signed-in
 * account, rather than signing in as a separate one.
 */
gotrue.get("/user/identities/authorize", async (c) => {
  const claims = await requireClaims(c.var.auth, c.req.header("authorization"));
  const provider = c.req.query("provider");

  if (!isSocialProvider(provider)) {
    throw errors.badRequest("validation_failed", `Unsupported provider: ${provider ?? ""}`);
  }
  if (!providerEnabled(c.var.cfg, provider)) {
    throw errors.badRequest(
      "provider_disabled",
      `Provider ${provider} is not enabled on this instance`,
    );
  }
  if (!claims.session_id) {
    throw errors.unauthorized("no_authorization", "This endpoint requires an active session");
  }

  const sessionRow = await c.var.db.query.session.findFirst({
    where: eq(sessionTable.id, claims.session_id),
  });
  if (!sessionRow) {
    throw errors.unauthorized("session_not_found", "Session not found");
  }

  const redirectTo = resolveRedirect(c.var.cfg, c.req.query("redirect_to"));
  const flowId = await startFlow(c.var.db, {
    provider,
    redirectTo,
    codeChallenge: c.req.query("code_challenge"),
    codeChallengeMethod: c.req.query("code_challenge_method"),
  });
  const callback = `${c.var.cfg.GOTRUE_URL}${BASE_PATH}/callback?flow=${flowId}`;

  // Linking runs as the current session, so better-auth attaches the new
  // provider account to this user instead of creating another one.
  const result = await c.var.auth.api.linkSocialAccount({
    body: { provider, callbackURL: callback },
    headers: new Headers({ authorization: `Bearer ${sessionRow.token}` }),
  });
  if (!result?.url) throw errors.internal("Provider did not return an authorization URL");
  return c.redirect(result.url, 302);
});

/** DELETE /user/identities/:identityId — unlinks a provider. */
gotrue.delete("/user/identities/:identityId", async (c) => {
  const claims = await requireClaims(c.var.auth, c.req.header("authorization"));
  const identityId = c.req.param("identityId");

  const ctx = await c.var.auth.$context;
  const accounts = await ctx.internalAdapter.findAccounts(claims.sub);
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
  return c.json(await userResponse(c.var.db, claims.sub));
});
