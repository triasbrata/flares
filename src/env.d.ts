export interface Env {
  DB: D1Database;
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
  /** When "true", signup returns a session immediately instead of requiring email confirmation. */
  MAILER_AUTOCONFIRM?: string;
  DISABLE_SIGNUP?: string;
  /** Mirrors GOTRUE_EXTERNAL_ANONYMOUS_USERS_ENABLED. Off unless "true". */
  ENABLE_ANONYMOUS?: string;
}
