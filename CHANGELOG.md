# Changelog

All notable changes to Flares are documented here.

Format: [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).
Versioning: [SemVer](https://semver.org/). Pre-1.0 — anything may change.

Every code change must add an entry under `[Unreleased]` in the same commit
(see CLAUDE.md "Mandatory documentation rule").

## [Unreleased]

### Added
- CLAUDE.md documentation rule #3: env var / secret changes must also update
  the GitHub wiki's Environment Variables page. (2026-07-22)
- GitHub Actions CI (`.github/workflows/ci.yml`): typecheck, e2e against a
  backgrounded `wrangler dev`, and coverage with a 78% line floor plus an
  uploaded HTML report. (2026-07-21)
- `test/oauth-live.mjs` + `pnpm test:oauth-live` + the
  `.github/workflows/oauth-live.yml` job: verifies the real Google and GitHub
  OAuth credentials are accepted by the providers (authorize endpoint for the
  client id, token endpoint for the secret) without driving a consent screen.
  Runs on push to `main` and manual dispatch only — never on `pull_request`,
  which would execute the PR's own copy of the workflow with the credentials
  in scope — under a gateable `oauth-live` environment. (2026-07-21)
- `CLAUDE.md`, `PROJECT_MAP.md`, and this changelog; documentation-sync rule
  for all future changes. (2026-07-21)

### Changed
- `test/e2e.mjs` reads the expected Google client id from `GOOGLE_CLIENT_ID`
  instead of hardcoding the placeholder, so the suite also passes against a
  Worker configured with real credentials. (2026-07-21)
- Docs (`CLAUDE.md`, `PROJECT_MAP.md`, `README.md`) reframed to the actual
  product vision: Flares is a single-project Supabase replacement fully on
  Cloudflare (one deployed service = one project); auth is the first surface.
  (2026-07-21)

## [0.1.0] — 2026-07-21

Initial development snapshot. History below reconstructed from git.

### Added
- GoTrue-compatible auth Worker scaffold on Cloudflare Workers + D1, wrapping
  better-auth behind a Hono router at `/auth/v1/*`. (`9486058`)
- Email/password endpoints: `POST /signup`, `POST /token?grant_type=password`,
  refresh-token grant, `POST /logout`. (`d80ecfd`)
- Anonymous sign-in (`POST /signup` with no credentials, gated by
  `ENABLE_ANONYMOUS`). (`05a7e0e`)
- Magic link, email OTP and password recovery: `POST /otp`, `POST /verify`,
  `GET /verify`, `POST /resend`, `POST /recover`. (`641e5a3`)
- API-key gate (`apikey` header vs `ANON_KEY`/`SERVICE_ROLE_KEY`), completed
  email/password change flows, D1-backed rate limiting. (`07ec75b`)
- Google and GitHub social sign-in: `GET /authorize`, `GET /callback`,
  PKCE-style flow state in `oauth_flow`. (`1801200`)
- Phone signup, phone SMS OTP and phone change; Twilio/console SMS backends;
  synthetic `@phone.flares.local` emails. (`77410b5`)
- TOTP multi-factor authentication: `POST /factors`, challenge, verify,
  unenroll; `aal2` token upgrades. (`ce973af`)
- Logout scope support (`global`/`local`/`others`) and identities
  list/unlink endpoints. (`325a989`)
- Self-contained e2e line-coverage harness (istanbul source instrumentation;
  workerd has no V8 coverage hook). Baseline 79.7% lines, 134 checks.
  (`3b34644`)
- README. (`9acbf19`)
