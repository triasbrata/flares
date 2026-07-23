export interface Env {
  DB: D1Database;
  /** Cloudflare Email Service binding. Absent unless `send_email` is configured. */
  EMAIL?: SendEmail;
  /** Signs/encrypts better-auth internals, including the stored JWKS private keys. */
  BETTER_AUTH_SECRET: string;
  /** Public origin this Worker is served from, e.g. https://auth.example.com */
  GOTRUE_URL: string;
  /** `iss` claim. Supabase uses `${GOTRUE_URL}/auth/v1`. */
  JWT_ISS?: string;
  /** `aud` claim. GoTrue default is "authenticated". */
  JWT_AUD?: string;
  /** Access token lifetime in seconds. GoTrue default is 3600. */
  JWT_EXP?: string;
  /** Comma-separated allowed origins for CORS. "*" to allow any. */
  ALLOWED_ORIGINS?: string;
  /** Anon key clients send as `apikey`. Phase 1: presence-checked only. */
  ANON_KEY?: string;
  SERVICE_ROLE_KEY?: string;
  /** Hard cap on rows one /rest/v1 GET may return (PostgREST max-rows). Default 1000. */
  REST_MAX_ROWS?: string;
  /** When "true", signup returns a session immediately instead of requiring email confirmation. */
  MAILER_AUTOCONFIRM?: string;
  DISABLE_SIGNUP?: string;
  /** Mirrors GOTRUE_EXTERNAL_ANONYMOUS_USERS_ENABLED. Off unless "true". */
  ENABLE_ANONYMOUS?: string;
  /** "cloudflare" to send through the EMAIL binding; anything else logs instead. */
  MAILER_BACKEND?: string;
  /** Sender address. Its domain must be onboarded to Email Sending. */
  MAILER_FROM?: string;
  MAILER_FROM_NAME?: string;
  /** Default post-verification redirect, mirroring GOTRUE_SITE_URL. */
  SITE_URL?: string;
  /** Comma-separated extra origins accepted as `redirect_to`. */
  ADDITIONAL_REDIRECT_URLS?: string;
  /** Minutes a magic link / OTP stays valid. GoTrue default is 60. */
  OTP_EXPIRY_MINUTES?: string;
  /**
   * Mirrors GOTRUE_SECURITY_UPDATE_PASSWORD_REQUIRE_REAUTHENTICATION. When
   * "true", changing the password on a session older than 24h requires a
   * nonce from GET /reauthenticate.
   */
  SECURITY_UPDATE_PASSWORD_REQUIRE_REAUTHENTICATION?: string;

  /** "true" to accept phone signups and phone OTP. */
  ENABLE_PHONE?: string;
  /** "twilio" to send through Twilio; anything else logs instead. */
  SMS_BACKEND?: string;
  SMS_ACCOUNT_SID?: string;
  SMS_AUTH_TOKEN?: string;
  SMS_FROM?: string;

  /**
   * Social providers. A provider is offered only when both halves are set.
   * The redirect URI to register with each provider is
   *   ${GOTRUE_URL}/auth/v1/callback/<provider>
   */
  GOOGLE_CLIENT_ID?: string;
  GOOGLE_CLIENT_SECRET?: string;
  GITHUB_CLIENT_ID?: string;
  GITHUB_CLIENT_SECRET?: string;
  /**
   * Comma-separated: first is the Services ID for the web flow, every id
   * (app bundle ids included) is accepted as ID-token audience for native
   * Sign in with Apple.
   */
  APPLE_CLIENT_ID?: string;
  /**
   * The pre-generated ES256 client-secret JWT (Apple caps validity at 6
   * months), as in GOTRUE_EXTERNAL_APPLE_SECRET — not the raw .p8 key.
   */
  APPLE_CLIENT_SECRET?: string;
}
