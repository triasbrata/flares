/**
 * Live-credential check for the social providers. Standalone: not part of
 * `test/e2e/run.ts` because it needs real provider credentials.
 *
 * The consent screen cannot be driven from CI, so the round trip stops short
 * of it. What this proves is that the credentials this Worker is configured
 * with are real and accepted by the provider:
 *
 *   1. /auth/v1/settings advertises the provider.
 *   2. /auth/v1/authorize hands back a redirect carrying the configured
 *      client id, our callback URL and a state parameter.
 *   3. The provider accepts that exact authorize request — a dead client id or
 *      an unregistered redirect_uri is rejected there. Google only; GitHub
 *      defers client id validation until after login.
 *   4. The provider accepts the client id *and secret* at its token endpoint.
 *      A deliberately bogus authorization code separates the two failures:
 *      live credentials fail on the code, dead credentials fail on the client.
 *
 * Nothing here reaches into the server's internals; it is all the public wire.
 *
 * Usage: node test/e2e/auth/oauth-live.ts
 *   FLARES_URL, FLARES_ANON_KEY  — the running Worker
 *   GOOGLE_CLIENT_ID / GOOGLE_CLIENT_SECRET  — checked when both are set
 *   GITHUB_CLIENT_ID / GITHUB_CLIENT_SECRET  — checked when both are set
 *
 * The provider's registered redirect URI must be
 * `${FLARES_URL}/auth/v1/callback/<provider>`, matching what better-auth sends.
 */
export {};

const BASE_URL = process.env.FLARES_URL ?? "http://localhost:8787";
const ANON = process.env.FLARES_ANON_KEY ?? "local-anon-key";

let failures = 0;
function check(name: string, ok: unknown, detail?: string): void {
  const pass = Boolean(ok);
  if (!pass) failures++;
  console.log(`${pass ? "PASS" : "FAIL"}  ${name}${detail && !pass ? `\n      ${detail}` : ""}`);
}

/** Truncated so a provider's HTML error page cannot flood the CI log. */
function excerpt(text: string): string {
  return text.replace(/\s+/g, " ").slice(0, 300);
}

interface Provider {
  name: string;
  host: string;
  clientId: string | undefined;
  clientSecret: string | undefined;
  /** Whether the provider rejected the authorize request; null when not checkable anonymously. */
  authorizeRejected: ((res: Response, body: string) => boolean) | null;
  tokenUrl: string;
  tokenBody: (id: string, secret: string) => URLSearchParams;
  /** The token-endpoint error reached only when the client id and secret were both accepted. */
  liveTokenError: string;
}

const PROVIDERS: Provider[] = [
  {
    name: "google",
    host: "accounts.google.com",
    clientId: process.env.GOOGLE_CLIENT_ID,
    clientSecret: process.env.GOOGLE_CLIENT_SECRET,
    /**
     * Google answers a bad client id — or a redirect_uri the OAuth app has
     * not registered — with a 302 to its own error page rather than a 4xx.
     */
    authorizeRejected: (res, body) =>
      res.status >= 400 ||
      (res.headers.get("location") ?? "").includes("/signin/oauth/error") ||
      /invalid_client|deleted_client|Access blocked/i.test(body),
    tokenUrl: "https://oauth2.googleapis.com/token",
    tokenBody: (id, secret) => new URLSearchParams({
      grant_type: "authorization_code",
      code: "flares-ci-not-a-real-code",
      client_id: id,
      client_secret: secret,
      redirect_uri: `${BASE_URL}/auth/v1/callback/google`,
    }),
    liveTokenError: "invalid_grant",
  },
  {
    name: "github",
    host: "github.com",
    clientId: process.env.GITHUB_CLIENT_ID,
    clientSecret: process.env.GITHUB_CLIENT_SECRET,
    /**
     * Not checkable anonymously: GitHub defers client id validation until
     * after login, so an unauthenticated authorize request bounces to /login
     * whether the client id is real or garbage. The token endpoint below is
     * what proves GitHub's credentials are live.
     */
    authorizeRejected: null,
    tokenUrl: "https://github.com/login/oauth/access_token",
    tokenBody: (id, secret) => new URLSearchParams({
      client_id: id,
      client_secret: secret,
      code: "flares-ci-not-a-real-code",
      redirect_uri: `${BASE_URL}/auth/v1/callback/github`,
    }),
    liveTokenError: "bad_verification_code",
  },
];

const configured = PROVIDERS.filter((p) => p.clientId && p.clientSecret);
if (configured.length === 0) {
  console.error("no provider credentials in the environment — nothing to check");
  process.exit(1);
}

const settingsRes = await fetch(`${BASE_URL}/auth/v1/settings`, { headers: { apikey: ANON } });
const settings: any = await settingsRes.json();

for (const provider of configured) {
  console.log(`\n--- ${provider.name} ---`);

  check(`${provider.name} is advertised in /settings`,
    settings.external?.[provider.name] === true,
    JSON.stringify(settings.external));

  // --- our side of the redirect ---------------------------------------
  const authorize = await fetch(
    `${BASE_URL}/auth/v1/authorize?provider=${provider.name}`,
    { headers: { apikey: ANON }, redirect: "manual" },
  );
  check(`/authorize redirects to ${provider.name}`, authorize.status === 302,
    `status=${authorize.status}`);

  const location = authorize.headers.get("location");
  if (!location) {
    check(`${provider.name} authorize URL is present`, false, "no Location header");
    continue;
  }
  const providerUrl = new URL(location);
  check(`the redirect targets ${provider.host}`, providerUrl.hostname === provider.host,
    providerUrl.hostname);
  check("the redirect carries the configured client id",
    providerUrl.searchParams.get("client_id") === provider.clientId,
    "client id in the redirect does not match the configured credential");
  check("the redirect_uri points back at this Worker",
    providerUrl.searchParams.get("redirect_uri") === `${BASE_URL}/auth/v1/callback/${provider.name}`,
    providerUrl.searchParams.get("redirect_uri") ?? "");
  check("the redirect carries state", Boolean(providerUrl.searchParams.get("state")));

  // --- the provider accepts that request ------------------------------
  // Following the redirect would land on a login page; stopping at the first
  // response keeps the check to "was the client id rejected".
  if (provider.authorizeRejected) {
    const providerRes = await fetch(providerUrl, { redirect: "manual" });
    const providerBody = providerRes.headers.get("content-type")?.includes("text/html")
      ? await providerRes.text()
      : "";
    check(`${provider.name} accepts the authorize request (client id and redirect_uri are live)`,
      !provider.authorizeRejected(providerRes, providerBody),
      `status=${providerRes.status} location=${providerRes.headers.get("location") ?? "-"} ${excerpt(providerBody)}`);
  }

  // --- the provider accepts the secret --------------------------------
  const tokenRes = await fetch(provider.tokenUrl, {
    method: "POST",
    headers: {
      "content-type": "application/x-www-form-urlencoded",
      accept: "application/json",
    },
    body: provider.tokenBody(provider.clientId!, provider.clientSecret!),
  });
  const tokenBody: any = await tokenRes.json().catch(() => ({}));
  check(`${provider.name} accepts the client secret (rejects only the bogus code)`,
    tokenBody.error === provider.liveTokenError,
    `error=${tokenBody.error ?? "-"} description=${tokenBody.error_description ?? "-"}`);
}

console.log(`\n${failures === 0 ? "all live-credential checks passed" : `${failures} check(s) failed`}`);
process.exit(failures === 0 ? 0 : 1);
