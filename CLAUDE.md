# CLAUDE.md — Flares

Flares is a Supabase replacement built entirely on Cloudflare's platform
(Workers, D1, and other Cloudflare products as the surface grows). It is
**single-project by design: one deployed Flares service serves exactly one
project** — the equivalent of one Supabase project, not a multi-tenant
platform. Project isolation = deployment isolation (own Worker, own D1
database, own secrets).

The current implementation covers the auth surface: a GoTrue-compatible auth
server backed by D1. The wire format is Supabase's: `@supabase/supabase-js`
must work against it unmodified. Internally it is
[better-auth](https://better-auth.com) behind a [Hono](https://hono.dev)
router that maps GoTrue's `/auth/v1/*` surface onto it. Future areas
(database REST, storage, realtime) follow the same rule: Supabase's wire
format on Cloudflare primitives.

Because the service is single-project, never add multi-tenancy constructs
(tenant/project columns, per-project key sets, project routing). `ANON_KEY` /
`SERVICE_ROLE_KEY` identify roles within the one project, exactly like a
Supabase project's keys.

**Wire compatibility is the product.** Any change to a response shape, status
code, error body, or redirect must match what real GoTrue does, not what seems
cleaner. When in doubt, check the GoTrue source or Supabase docs before
changing behavior.

## Mandatory documentation rule

Every change to this repository MUST also update:

1. **`PROJECT_MAP.md`** — if the change adds/removes/renames a file, export,
   route, DB table/column, env var, or changes what a module is responsible
   for, update the corresponding section so the map stays an accurate
   retrieval source.
2. **`CHANGELOG.md`** — add an entry under `[Unreleased]` in the matching
   category (`Added` / `Changed` / `Fixed` / `Removed` / `Security`), one line
   per user-visible or developer-visible change.
3. **The GitHub wiki** — if the change adds, removes, or renames an env var
   or secret (anything on `Env` in `src/env.d.ts`, `wrangler.jsonc` `vars`,
   or `.dev.vars.example`), update the
   [Environment Variables page](https://github.com/triasbrata/flares/wiki/Environment-Variables)
   with the var's purpose and a usage example. The wiki is a git repo:
   `git clone git@github.com:triasbrata/flares.wiki.git`, edit
   `Environment-Variables.md`, commit, push.

A change is not done until these files reflect it. Include `PROJECT_MAP.md`
and `CHANGELOG.md` in the same commit as the code change.

## Commands

```sh
pnpm dev                 # wrangler dev on http://localhost:8787
pnpm typecheck           # tsc --noEmit — run before considering any change done
pnpm test:e2e            # full e2e suite against a running `pnpm dev`
pnpm test:coverage       # self-contained: own wrangler on :8901, istanbul line coverage
pnpm db:generate         # drizzle-kit generate (after editing src/db/schema.ts)
pnpm db:migrate:local    # apply migrations to local D1
pnpm db:migrate:remote   # apply migrations to remote D1
pnpm deploy              # wrangler deploy
```

Local setup: `cp .dev.vars.example .dev.vars`, fill `BETTER_AUTH_SECRET`,
`ANON_KEY`, `SERVICE_ROLE_KEY` (generate with `openssl rand -base64 32`), then
`pnpm db:migrate:local`.

## Architecture

```
src/index.ts       Hono app: CORS, API-key gate, health/settings, mounts gotrue router
src/auth.ts        better-auth instance — built PER REQUEST (D1 needs fetch scope)
src/gotrue/        GoTrue-shaped handlers and request/response mapping
  routes.ts        every /auth/v1/* route (the big one, ~1150 lines)
  session.ts       access/refresh token issue + rotation
  otp.ts           magic link, email/phone OTP issue + consume
  oauth.ts         social login flow state (oauth_flow table)
  mfa.ts           TOTP factors, challenges, aal2
  user.ts          row → GoTrue user/identity JSON mapping
  settings.ts      GET /settings payload
  errors.ts        GotrueError + error response shapes
src/lib/           JWT verify, TOTP, rate limiting, mail + SMS backends, apikey gate
src/db/schema.ts   drizzle schema — single source of truth for tables
migrations/        generated D1 migrations (never edit applied ones)
test/e2e.mjs       the only test suite — drives the server through supabase-js
scripts/coverage/  istanbul source-instrumentation harness (workerd has no V8 hook)
```

Details per file (exports, routes, tables, env vars): see `PROJECT_MAP.md`.

## Hard constraints

- **better-auth is created per request** (`createAuth(env)` in `src/auth.ts`).
  D1 is only usable inside fetch scope. Never hoist it to module scope.
- **Tokens are asymmetric JWTs.** Signing keys live in the `jwks` table
  (encrypted with `BETTER_AUTH_SECRET`) and are published at
  `/auth/v1/.well-known/jwks.json`. Do not introduce symmetric signing.
- **Schema changes** go through `src/db/schema.ts` → `pnpm db:generate` →
  commit the generated migration. Never hand-edit an applied migration;
  add a new one.
- **GoTrue error shapes matter.** Use `errors.*` / `GotrueError` from
  `src/gotrue/errors.ts`; supabase-js parses these bodies.
- **Phone users** are stored with a synthetic email
  `<phone>@phone.flares.local` (`syntheticPhoneEmail` in `src/gotrue/otp.ts`)
  because better-auth requires an email. Preserve this invariant.
- **Rate limiting** is D1-backed (`rate_limit` table, `src/lib/ratelimit.ts`).
  New endpoints that send mail/SMS or accept credentials must call
  `enforceRateLimit`.
- **Secrets** (`BETTER_AUTH_SECRET`, `ANON_KEY`, `SERVICE_ROLE_KEY`, provider
  client secrets, Twilio creds) live in `.dev.vars` locally and
  `wrangler secret put` in prod. Never put them in `wrangler.jsonc` vars,
  never commit `.dev.vars`.

## Testing rules

- `test/e2e.mjs` never reaches into server internals — everything goes through
  the real `supabase-js` client. If a behavior can't be tested through the
  client, a Supabase app couldn't use it either. Keep it that way.
- OTP codes are read back out of the dev log (console mail/SMS backends), the
  same path an inbox would take. Don't add test-only endpoints to leak codes.
- New features need e2e checks in `test/e2e.mjs`. Run `pnpm dev` in one
  terminal, `pnpm test:e2e` in another. `pnpm typecheck` must pass.
- Coverage baseline: ~80% lines. Uncovered remainder is third-party paths
  (OAuth exchange, real mail/SMS delivery) — don't chase it with mocks.

## Conventions

- TypeScript, ESM, no default exports except the Worker entry (`src/index.ts`).
- Route handlers stay in `src/gotrue/routes.ts`; logic that is reusable or
  testable moves to a sibling module (`otp.ts`, `session.ts`, …).
- Commit style: conventional commits (`feat:`, `fix:`, `chore:`, `test:`,
  `docs:`), imperative mood, as in existing history.
- Env vars: string-typed on `Env` (`src/env.d.ts`), boolean-ish ones compared
  against `"true"`. New vars must be added to `src/env.d.ts` (with a doc
  comment), `wrangler.jsonc` (if non-secret), and `.dev.vars.example`
  (if secret).
