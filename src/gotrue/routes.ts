import { eq } from "drizzle-orm";
import { Hono } from "hono";

import { createDb, type Auth, type Db } from "../auth";
import type { Env } from "../env";
import { user as userTable } from "../db/schema";
import { bearerFrom, verifyAccessToken } from "../lib/jwt";
import { errors, GotrueError } from "./errors";
import { issueSession, revokeSession, rotateSession } from "./session";
import { toGotrueUser, parseJson } from "./user";

type Vars = { auth: Auth; db: Db };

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

async function loadUser(db: Db, id: string) {
  const row = await db.query.user.findFirst({ where: eq(userTable.id, id) });
  if (!row) throw errors.notFound("user_not_found", "User not found");
  return row;
}

/** Resolves the caller from the `Authorization: Bearer <access token>` header. */
async function requireClaims(auth: Auth, header: string | undefined) {
  const token = bearerFrom(header);
  if (!token) throw errors.unauthorized("no_authorization", "This endpoint requires a Bearer token");
  return verifyAccessToken(auth, token);
}

export const gotrue = new Hono<{ Bindings: Env; Variables: Vars }>();

gotrue.use("*", async (c, next) => {
  c.set("db", createDb(c.env));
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

  if (c.env.DISABLE_SIGNUP === "true") {
    throw errors.unprocessable("signup_disabled", "Signups not allowed for this instance");
  }

  // auth-js has no dedicated anonymous endpoint: `signInAnonymously()` posts
  // to /signup with neither an email nor a phone, and the server infers it.
  if (!body.email && !body.phone) {
    if (c.env.ENABLE_ANONYMOUS !== "true") {
      throw errors.unprocessable("anonymous_provider_disabled", "Anonymous sign-ins are disabled");
    }

    let anon: Awaited<ReturnType<typeof auth.api.signInAnonymous>>;
    try {
      anon = await auth.api.signInAnonymous();
    } catch (err) {
      throw mapAuthError(err);
    }
    if (!anon?.token) throw errors.internal("Failed to create anonymous user");

    await stampGotrueColumns(db, c.env, anon.user.id, {
      metadata: body.data ?? {},
      provider: "anonymous",
      signedIn: true,
      // An anonymous user has no email to confirm, so it must not inherit the
      // instance-wide autoconfirm stamp.
      skipEmailConfirm: true,
    });

    return c.json(await issueSession(auth, db, c.env, anon.token));
  }

  if (body.phone) {
    throw errors.unprocessable("validation_failed", "Phone signups are not enabled");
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

  await stampGotrueColumns(db, c.env, result.user.id, {
    metadata: body.data ?? {},
    provider: "email",
    signedIn: Boolean(result.token),
  });

  // With email confirmation required, GoTrue answers with the bare user
  // object and no session; auth-js treats `session: null` as "check inbox".
  if (!result.token) {
    return c.json(toGotrueUser(await loadUser(db, result.user.id)));
  }

  return c.json(await issueSession(auth, db, c.env, result.token));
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
    if (!body.email) throw errors.invalidGrant("Invalid login credentials");
    if (!body.password) throw errors.invalidGrant("Invalid login credentials");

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

    return c.json(await issueSession(auth, db, c.env, result.token));
  }

  if (grantType === "refresh_token") {
    if (!body.refresh_token) {
      throw errors.invalidGrant("Invalid Refresh Token: Refresh Token Not Found");
    }
    return c.json(await rotateSession(auth, db, c.env, body.refresh_token));
  }

  throw errors.unsupportedGrantType(`unsupported grant type: ${grantType ?? ""}`);
});

/** GET /user — returns the caller's profile. */
gotrue.get("/user", async (c) => {
  const claims = await requireClaims(c.var.auth, c.req.header("authorization"));
  return c.json(toGotrueUser(await loadUser(c.var.db, claims.sub)));
});

/** PUT /user — updates email, password, or `user_metadata`. */
gotrue.put("/user", async (c) => {
  const auth = c.var.auth;
  const db = c.var.db;
  const claims = await requireClaims(auth, c.req.header("authorization"));
  const body = await c.req.json<{
    email?: string;
    password?: string;
    data?: Record<string, unknown>;
  }>().catch(() => ({}) as Record<string, never>);

  const current = await loadUser(db, claims.sub);

  if (body.password) {
    // Changing a password through better-auth needs the session, not the JWT,
    // so it is applied via the session bound to this access token.
    throw errors.unprocessable(
      "validation_failed",
      "Password updates are not supported yet",
    );
  }

  if (body.email && body.email !== current.email) {
    throw errors.unprocessable("validation_failed", "Email updates are not supported yet");
  }

  if (body.data) {
    const merged = { ...parseJson(current.userMetadata), ...body.data };
    await db
      .update(userTable)
      .set({ userMetadata: JSON.stringify(merged), updatedAt: new Date() })
      .where(eq(userTable.id, claims.sub));
  }

  return c.json(toGotrueUser(await loadUser(db, claims.sub)));
});

/** POST /logout — revokes the current session. Always 204, like GoTrue. */
gotrue.post("/logout", async (c) => {
  const claims = await requireClaims(c.var.auth, c.req.header("authorization"));
  if (claims.session_id) {
    await revokeSession(c.var.db, claims.session_id);
  }
  return c.body(null, 204);
});
