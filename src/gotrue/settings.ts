import { enabledProviders } from "../auth";
import type { Env } from "../env";

/**
 * Response of `GET /settings`, mirroring GoTrue's `internal/api/settings.go`.
 * Studio and some client integrations read this to decide which sign-in
 * options to render, so unsupported providers must be present and `false`
 * rather than omitted.
 */
export interface Settings {
  external: Record<string, boolean>;
  disable_signup: boolean;
  mailer_autoconfirm: boolean;
  phone_autoconfirm: boolean;
  sms_provider: string;
  saml_enabled: boolean;
}

const KNOWN_PROVIDERS = [
  "anonymous_users",
  "apple",
  "azure",
  "bitbucket",
  "discord",
  "facebook",
  "figma",
  "github",
  "gitlab",
  "google",
  "keycloak",
  "kakao",
  "linkedin",
  "linkedin_oidc",
  "notion",
  "slack",
  "slack_oidc",
  "spotify",
  "twitch",
  "twitter",
  "workos",
  "zoom",
  "email",
  "phone",
] as const;

/** Providers wired up so far. Grows as later phases land. */
const ENABLED = new Set<string>(["email"]);

export function buildSettings(env: Env): Settings {
  const external: Record<string, boolean> = {};
  for (const provider of KNOWN_PROVIDERS) {
    external[provider] = ENABLED.has(provider);
  }
  external.anonymous_users = env.ENABLE_ANONYMOUS === "true";
  external.phone = env.ENABLE_PHONE === "true";
  for (const provider of Object.keys(enabledProviders(env))) {
    external[provider] = true;
  }

  return {
    external,
    disable_signup: env.DISABLE_SIGNUP === "true",
    mailer_autoconfirm: env.MAILER_AUTOCONFIRM === "true",
    phone_autoconfirm: false,
    sms_provider: env.ENABLE_PHONE === "true" ? (env.SMS_BACKEND ?? "console") : "",
    saml_enabled: false,
  };
}
