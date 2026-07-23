import type { Auth, SocialProvider } from "../../auth";
import { enabledProviders, SOCIAL_PROVIDERS } from "../../auth";
import type { Env } from "../../env";
import { base64UrlEncode, randomHexId } from "../../lib/encoding";
import { errors } from "../errors";
import type { IOauthFlowRepository, OauthFlowRow } from "../repositories/oauth-flow.repository";

export function isSocialProvider(value: string | undefined): value is SocialProvider {
  return typeof value === "string" && (SOCIAL_PROVIDERS as readonly string[]).includes(value);
}

export interface IOauthService {
  providerEnabled(provider: string): boolean;
  startFlow(args: {
    provider: SocialProvider;
    redirectTo: string;
    codeChallenge?: string;
    codeChallengeMethod?: string;
  }): Promise<string>;
  loadFlow(id: string): Promise<OauthFlowRow>;
  attachAuthCode(id: string, sessionId: string): Promise<string>;
  markConsumed(id: string): Promise<void>;
  exchangeAuthCode(args: {
    authCode: string;
    codeVerifier?: string;
  }): Promise<{ sessionId: string }>;
  providerAuthorizeUrl(args: {
    provider: SocialProvider;
    callbackURL: string;
    errorCallbackURL: string;
    scopes?: string[];
  }): Promise<string>;
  linkAuthorizeUrl(args: {
    provider: SocialProvider;
    callbackURL: string;
    sessionToken: string;
  }): Promise<string>;
}

/** Social sign-in flow state (oauth_flow table) and provider URL brokering. */
export class OauthService implements IOauthService {
  constructor(
    private readonly auth: Auth,
    private readonly cfg: Env,
    private readonly flows: IOauthFlowRepository,
  ) {}

  providerEnabled(provider: string): boolean {
    return provider in enabledProviders(this.cfg);
  }

  /**
   * Opens a flow and returns its id, which rides along as a query parameter on
   * the callback URL handed to better-auth.
   */
  async startFlow(args: {
    provider: SocialProvider;
    redirectTo: string;
    codeChallenge?: string;
    codeChallengeMethod?: string;
  }): Promise<string> {
    const id = randomHexId();
    const now = new Date();
    await this.flows.insert({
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

  async loadFlow(id: string): Promise<OauthFlowRow> {
    const row = await this.flows.findById(id);
    if (!row) throw errors.badRequest("bad_oauth_state", "OAuth state not found");
    if (row.consumedAt) throw errors.badRequest("bad_oauth_state", "OAuth state already used");
    if (new Date(row.expiresAt).getTime() <= Date.now()) {
      throw errors.badRequest("bad_oauth_state", "OAuth state expired");
    }
    return row;
  }

  /** Attaches an authorisation code to a flow, for the PKCE exchange. */
  async attachAuthCode(id: string, sessionId: string): Promise<string> {
    const authCode = randomHexId();
    await this.flows.setAuthCode(id, authCode, sessionId);
    return authCode;
  }

  markConsumed(id: string): Promise<void> {
    return this.flows.markConsumed(id);
  }

  /**
   * Exchanges an authorisation code for the session it stands for, checking
   * the PKCE verifier.
   */
  async exchangeAuthCode(args: {
    authCode: string;
    codeVerifier?: string;
  }): Promise<{ sessionId: string }> {
    const row = await this.flows.findByAuthCode(args.authCode);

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

    if (!(await this.flows.claim(row.id))) throw invalid();

    return { sessionId: row.sessionId };
  }

  /**
   * Asks better-auth for the provider's authorisation URL.
   *
   * better-auth runs the provider round trip and its own callback at
   * /auth/v1/callback/<provider> — that, not GoTrue's bare /auth/v1/callback,
   * is the redirect URI to register with the provider.
   */
  async providerAuthorizeUrl(args: {
    provider: SocialProvider;
    callbackURL: string;
    errorCallbackURL: string;
    scopes?: string[];
  }): Promise<string> {
    const result = await this.auth.api.signInSocial({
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

  /**
   * Provider URL for linking another provider to the signed-in account.
   * Linking runs as the current session, so better-auth attaches the new
   * provider account to this user instead of creating another one.
   */
  async linkAuthorizeUrl(args: {
    provider: SocialProvider;
    callbackURL: string;
    sessionToken: string;
  }): Promise<string> {
    const result = await this.auth.api.linkSocialAccount({
      body: { provider: args.provider, callbackURL: args.callbackURL },
      headers: new Headers({ authorization: `Bearer ${args.sessionToken}` }),
    });
    if (!result?.url) throw errors.internal("Provider did not return an authorization URL");
    return result.url;
  }
}
