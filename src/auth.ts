import { betterAuth } from "better-auth";
import { drizzleAdapter } from "better-auth/adapters/drizzle";
import { anonymous } from "better-auth/plugins/anonymous";
import { bearer } from "better-auth/plugins/bearer";
import { jwt } from "better-auth/plugins/jwt";
import { drizzle } from "drizzle-orm/d1";

import type { Env } from "./env";
import { schema } from "./db/schema";

export const BASE_PATH = "/auth/v1";

export const SOCIAL_PROVIDERS = ["apple", "google", "github"] as const;
export type SocialProvider = (typeof SOCIAL_PROVIDERS)[number];

/** A provider counts as configured only when both credentials are present. */
export function enabledProviders(env: Env) {
  const providers: Record<string, { clientId: string | string[]; clientSecret: string }> = {};
  if (env.GOOGLE_CLIENT_ID && env.GOOGLE_CLIENT_SECRET) {
    // Comma-separated, like GOTRUE_EXTERNAL_GOOGLE_CLIENT_ID: the first id is
    // used for the web OAuth flow; every id is an acceptable `aud` when
    // verifying a native sign-in's ID token (iOS/Android apps have their own).
    const ids = env.GOOGLE_CLIENT_ID.split(",").map((s) => s.trim()).filter(Boolean);
    providers.google = {
      clientId: ids.length === 1 ? ids[0]! : ids,
      clientSecret: env.GOOGLE_CLIENT_SECRET,
    };
  }
  if (env.GITHUB_CLIENT_ID && env.GITHUB_CLIENT_SECRET) {
    providers.github = {
      clientId: env.GITHUB_CLIENT_ID,
      clientSecret: env.GITHUB_CLIENT_SECRET,
    };
  }
  if (env.APPLE_CLIENT_ID && env.APPLE_CLIENT_SECRET) {
    // Like Google: comma-separated ids. The first (the Services ID) drives
    // the web flow; native apps sign in with an ID token whose `aud` is
    // their bundle id, so every id is accepted as audience.
    const ids = env.APPLE_CLIENT_ID.split(",").map((s) => s.trim()).filter(Boolean);
    providers.apple = {
      clientId: ids.length === 1 ? ids[0]! : ids,
      // The pre-generated ES256 client-secret JWT (signed with the .p8 key),
      // same as GOTRUE_EXTERNAL_APPLE_SECRET. Apple caps its validity at 6
      // months; rotate it before it expires.
      clientSecret: env.APPLE_CLIENT_SECRET,
    };
  }
  return providers;
}

export type Auth = ReturnType<typeof createAuth>;
export type Db = ReturnType<typeof createDb>;

/** GoTrue columns are written straight through drizzle; better-auth marks them
 * `input: false` so they cannot be set through its own API surface. */
export function createDb(env: Env) {
  return drizzle(env.DB, { schema });
}

/**
 * D1 bindings only exist inside `fetch()`, so the auth instance is built per
 * request rather than at module scope. Construction is cheap (no I/O); the
 * signing keys are read from the `jwks` table lazily on first sign.
 */
export function createAuth(env: Env) {
  const db = createDb(env);
  const issuer = env.JWT_ISS ?? `${env.GOTRUE_URL}${BASE_PATH}`;
  const audience = env.JWT_AUD ?? "authenticated";
  const expiresIn = Number(env.JWT_EXP ?? 3600);

  return betterAuth({
    database: drizzleAdapter(db, { provider: "sqlite", schema }),
    secret: env.BETTER_AUTH_SECRET,
    baseURL: env.GOTRUE_URL,
    basePath: BASE_PATH,

    socialProviders: enabledProviders(env),

    account: {
      accountLinking: {
        enabled: true,
        // Matches GoTrue: providers that assert a verified email fold into the
        // existing account for that address instead of creating a duplicate.
        trustedProviders: ["apple", "google", "github"],
      },
    },

    emailAndPassword: {
      enabled: true,
      // GoTrue's own minimum. Overridable per deployment later.
      minPasswordLength: 6,
      requireEmailVerification: env.MAILER_AUTOCONFIRM !== "true",
    },

    session: {
      additionalFields: {
        aal: { type: "string", required: false, input: false, defaultValue: "aal1" },
      },
    },

    // Declared so better-auth persists and returns these columns; the GoTrue
    // shim reads them when shaping user/session responses and JWT claims.
    user: {
      additionalFields: {
        aud: { type: "string", required: false, input: false, defaultValue: "authenticated" },
        role: { type: "string", required: false, input: false, defaultValue: "authenticated" },
        phone: { type: "string", required: false, input: false },
        emailConfirmedAt: { type: "date", required: false, input: false },
        phoneConfirmedAt: { type: "date", required: false, input: false },
        lastSignInAt: { type: "date", required: false, input: false },
        bannedUntil: { type: "date", required: false, input: false },
        deletedAt: { type: "date", required: false, input: false },
        isSsoUser: { type: "boolean", required: false, input: false, defaultValue: false },
        appMetadata: { type: "string", required: false, input: false, defaultValue: "{}" },
        userMetadata: { type: "string", required: false, input: false, defaultValue: "{}" },
      },
    },

    plugins: [
      // Lets the shim resolve a session from `Authorization: Bearer <session
      // token>` when calling better-auth server-side, instead of forging cookies.
      bearer(),
      // Anonymous users still need a row in `user`, and `email` is UNIQUE, so
      // the plugin mints a synthetic address. `toGotrueUser` blanks it out of
      // responses; GoTrue reports anonymous users with an empty email.
      anonymous({ emailDomainName: "anonymous.flares.local" }),
      jwt({
        jwks: {
          keyPairConfig: { alg: "ES256" },
          // Resolved against basePath, so the public URL is
          // /auth/v1/.well-known/jwks.json — where supabase-js looks.
          jwksPath: "/.well-known/jwks.json",
        },
        jwt: {
          issuer,
          audience,
          expirationTime: `${expiresIn}s`,
          getSubject: ({ user }) => user.id,
          definePayload: ({ user, session }) => ({
            // Claim set mirrors GoTrue's AccessTokenClaims.
            aud: (user.aud as string) ?? audience,
            role: (user.role as string) ?? "authenticated",
            email: user.email ?? "",
            phone: (user.phone as string) ?? "",
            app_metadata: parseJson(user.appMetadata),
            user_metadata: parseJson(user.userMetadata),
            is_anonymous: Boolean(user.isAnonymous),
            session_id: session.id,
            aal: (session.aal as string) ?? "aal1",
            // GoTrue reports which methods were used; clients read this to
            // decide whether to prompt for a second factor.
            amr: [{ method: session.aal === "aal2" ? "totp" : "password" }],
          }),
        },
      }),
    ],
  });
}

function parseJson(value: unknown): Record<string, unknown> {
  if (typeof value !== "string" || value.length === 0) return {};
  try {
    const parsed = JSON.parse(value);
    return parsed && typeof parsed === "object" ? (parsed as Record<string, unknown>) : {};
  } catch {
    return {};
  }
}
