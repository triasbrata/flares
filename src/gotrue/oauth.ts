import { and, eq, isNull } from "drizzle-orm";

import type { Auth, Db } from "../auth";
import { enabledProviders, SOCIAL_PROVIDERS, type SocialProvider } from "../auth";
import type { Env } from "../env";
import { oauthFlow } from "../db/schema";
import { errors } from "./errors";

export function isSocialProvider(value: string | undefined): value is SocialProvider {
  return typeof value === "string" && (SOCIAL_PROVIDERS as readonly string[]).includes(value);
}

export function providerEnabled(env: Env, provider: string): boolean {
  return provider in enabledProviders(env);
}

function randomId(): string {
  const bytes = crypto.getRandomValues(new Uint8Array(32));
  return [...bytes].map((b) => b.toString(16).padStart(2, "0")).join("");
}

function base64UrlEncode(bytes: ArrayBuffer): string {
  return btoa(String.fromCharCode(...new Uint8Array(bytes)))
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/, "");
}

/**
 * Opens a flow and returns its id, which rides along as a query parameter on
 * the callback URL handed to better-auth.
 */
export async function startFlow(
  db: Db,
  args: {
    provider: SocialProvider;
    redirectTo: string;
    codeChallenge?: string;
    codeChallengeMethod?: string;
  },
): Promise<string> {
  const id = randomId();
  const now = new Date();
  await db.insert(oauthFlow).values({
    id,
    provider: args.provider,
    redirectTo: args.redirectTo,
    codeChallenge: args.codeChallenge ?? null,
    codeChallengeMethod: args.codeChallengeMethod ?? null,
    authCode: null,
    sessionId: null,
    consumedAt: null,
    // Long enough for a human to finish a consent screen, short enough that
    // abandoned flows do not linger.
    expiresAt: new Date(now.getTime() + 10 * 60_000),
    createdAt: now,
  });
  return id;
}

export async function loadFlow(db: Db, id: string) {
  const row = await db.query.oauthFlow.findFirst({ where: eq(oauthFlow.id, id) });
  if (!row) throw errors.badRequest("bad_oauth_state", "OAuth state not found");
  if (row.consumedAt) throw errors.badRequest("bad_oauth_state", "OAuth state already used");
  if (new Date(row.expiresAt).getTime() <= Date.now()) {
    throw errors.badRequest("bad_oauth_state", "OAuth state expired");
  }
  return row;
}

/** Attaches an authorisation code to a flow, for the PKCE exchange. */
export async function attachAuthCode(
  db: Db,
  id: string,
  sessionId: string,
): Promise<string> {
  const authCode = randomId();
  await db
    .update(oauthFlow)
    .set({ authCode, sessionId })
    .where(eq(oauthFlow.id, id));
  return authCode;
}

export async function markConsumed(db: Db, id: string): Promise<void> {
  await db.update(oauthFlow).set({ consumedAt: new Date() }).where(eq(oauthFlow.id, id));
}

/**
 * Exchanges an authorisation code for the session it stands for, checking the
 * PKCE verifier.
 *
 * The code is claimed with a conditional UPDATE, so it cannot be redeemed
 * twice even if two requests arrive together.
 */
export async function exchangeAuthCode(
  db: Db,
  args: { authCode: string; codeVerifier?: string },
): Promise<{ sessionId: string }> {
  const row = await db.query.oauthFlow.findFirst({
    where: eq(oauthFlow.authCode, args.authCode),
  });

  const invalid = () => errors.invalidGrant("invalid flow state, no valid flow state found");

  if (!row || !row.sessionId) throw invalid();
  if (row.consumedAt) throw invalid();
  if (new Date(row.expiresAt).getTime() <= Date.now()) throw invalid();

  if (row.codeChallenge) {
    if (!args.codeVerifier) throw invalid();
    const method = row.codeChallengeMethod ?? "s256";

    let derived: string;
    if (method.toLowerCase() === "plain") {
      derived = args.codeVerifier;
    } else {
      const digest = await crypto.subtle.digest(
        "SHA-256",
        new TextEncoder().encode(args.codeVerifier),
      );
      derived = base64UrlEncode(digest);
    }
    if (derived !== row.codeChallenge) throw invalid();
  }

  const claimed = await db
    .update(oauthFlow)
    .set({ consumedAt: new Date() })
    .where(and(eq(oauthFlow.id, row.id), isNull(oauthFlow.consumedAt)))
    .returning({ id: oauthFlow.id });
  if (claimed.length === 0) throw invalid();

  return { sessionId: row.sessionId };
}

/**
 * Asks better-auth for the provider's authorisation URL.
 *
 * better-auth runs the provider round trip and its own callback at
 * /auth/v1/callback/<provider> — that, not GoTrue's bare /auth/v1/callback, is
 * the redirect URI to register with the provider.
 */
export async function providerAuthorizeUrl(
  auth: Auth,
  args: { provider: SocialProvider; callbackURL: string; errorCallbackURL: string; scopes?: string[] },
): Promise<string> {
  const result = await auth.api.signInSocial({
    body: {
      provider: args.provider,
      callbackURL: args.callbackURL,
      errorCallbackURL: args.errorCallbackURL,
      ...(args.scopes?.length ? { scopes: args.scopes } : {}),
    },
  });
  if (!result?.url) throw errors.internal("Provider did not return an authorization URL");
  return result.url;
}
