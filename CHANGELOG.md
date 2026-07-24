# Changelog

All notable changes to Flares are documented here.

Format: [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).
Versioning: [SemVer](https://semver.org/). Pre-1.0 — anything may change.

Every code change must add an entry under `[Unreleased]` in the same commit
(see CLAUDE.md "Mandatory documentation rule").

## [Unreleased]

### Added
- Schema introspection on the admin surface for the dashboard's Table Editor:
  `GET /admin/v1/tables` lists the exposable userland tables
  (`{ tables: [{ name }] }`, internal Flares/SQLite tables hidden, sorted by
  name) and `GET /admin/v1/tables/:table` describes one table's columns
  (`name`, `type`, `pk`, `notnull`, `default`), `primaryKey`, and
  `foreignKeys` (`{ column, references: { table, column } }`); 404 (GoTrue
  envelope, `table_not_found`) for hidden/missing tables. Service-role gated.
  New `src/admin/handlers/schema.handler.ts`,
  `src/admin/services/schema.service.ts`,
  `src/admin/repositories/schema.repository.ts` (raw `sqlite_master` read +
  reuse of the REST `TableRepository`); e2e suite
  `test/e2e/rest/introspect.test.ts`. (2026-07-24)

### Changed
- Extended REST introspection `ColumnInfo`/`TableRepository.tableInfo` to also
  carry a column's `notnull` flag and `default` expression, and to preserve
  the declared type as written (previously uppercased; `type` is not used in
  the REST wire output). Backs the admin Table-Editor introspection.
  (2026-07-24)
- Converted the handler layer on all three surfaces (`src/gotrue/`,
  `src/rest/`, `src/admin/`) from per-request handler classes to stateless
  exported functions — one function per endpoint, container read from
  `c.var.svc` inside the function. Routes now register handler functions
  directly (`gotrue.post("/signup", signUp)`) instead of
  `(c) => new XHandler(c.var.svc).method(c)`, removing the per-route
  instantiation closures. Services/repositories keep class + `I*` interface
  DI; wire behavior unchanged. (2026-07-24)
- Restructured the admin surface (`src/admin/`) into the same strict
  handler → service → repository architecture as gotrue/rest — the last
  surface to migrate; the shape is now uniform across the codebase:
  `handlers/` (`config.handler.ts`, `policy.handler.ts`), `services/`
  (`AdminAuthService` — service-role gate; `ConfigService` — override
  list/set/remove with key validation over `src/lib/config.ts`;
  `PolicyService` — policy body validation + CRUD), `repositories/`
  (`PolicyAdminRepository` — full `rest_policy` CRUD), wired per request by
  `container.ts` (`buildAdminContainer`). `routes.ts` shrank from ~240 lines
  to registration + gate middleware; the gate now reuses `bearerFrom` from
  `src/lib/jwt.ts`. Wire behavior unchanged (full e2e suite passes).
  (2026-07-24)
- Restructured the REST surface (`src/rest/`) into the same strict
  handler → service → repository architecture as `src/gotrue/`:
  `handlers/` (query/insert/update/delete/rpc + Prefer/single/projection
  helpers), `services/` (`RestDataService` — RLS-aware select/insert/update/
  delete orchestration; `RlsService` — policy loading + USING/WITH CHECK
  enforcement; `RestAuthService` — PostgREST-style role resolution),
  `repositories/` (`TableRepository` — PRAGMA introspection + raw D1
  execution; `PolicyRepository` — `rest_policy` reads), wired per request by
  `container.ts` (`buildRestContainer`). `routes.ts` shrank from ~350 lines
  to registration only; `rls.ts` is now the pure compilation half
  (`compileExpr`/`checkFragment` — still shared with the admin policy
  validator) and `introspect.ts` keeps only exposure rules + types. Pure
  modules `parser.ts`/`sql.ts`/`errors.ts` unchanged. Wire behavior
  unchanged (full e2e suite passes). (2026-07-23)
- Restructured the GoTrue surface (`src/gotrue/`) into a strict
  handler → service → repository architecture with class-based constructor DI:
  `handlers/` (HTTP parsing/response only), `services/` (business logic behind
  `I*Service` interfaces), `repositories/` (all drizzle/D1 access behind
  `I*Repository` interfaces), wired per request by `container.ts`
  (`buildContainer`). `routes.ts` shrank from ~1385 lines of inline logic to
  route registration only; the old mixed modules (`session.ts`, `otp.ts`,
  `mfa.ts`, `oauth.ts`) were split into their service/repository halves. Wire
  behavior is unchanged (full e2e suite passes). Duplicated helpers were
  unified: `parseJson` → `src/lib/json.ts`, base64url/random tokens →
  `src/lib/encoding.ts`, bearer-claims guard → `requireClaims` in
  `src/lib/jwt.ts`, `mapAuthError` → `src/gotrue/errors.ts`,
  `syntheticPhoneEmail`/`PHONE_EMAIL_DOMAIN` → `src/gotrue/user.ts`,
  rate-limit policies → `services/ratelimit.service.ts`, `redirect_to`
  validation → `src/gotrue/redirect.ts`. CLAUDE.md now documents the
  architecture rules (handler → service → repository + DRY/KISS/SOLID) as
  mandatory for all future development; admin/rest surfaces migrate in a
  follow-up. (2026-07-23)
- Credential-verification rate limit raised from 10 to 30 attempts per
  5-minute window, matching GoTrue's `GOTRUE_RATE_LIMIT_VERIFY` default
  (`services/ratelimit.service.ts`). (2026-07-23)
- e2e: raw `GET /verify` link-click fetches (redirects, email-otp, apikey
  suites) now send the per-run synthetic client IP, so repeated local runs
  no longer trip the shared-IP verify rate limit. (2026-07-23)

### Added
- Runtime configuration overrides: the new `config` table (migration `0007`,
  `src/lib/config.ts`) lets every `Env` tunable be changed at request time
  without a redeploy. `resolveConfig(env, db)` overlays overrides onto the
  deployment env once per request; handlers read the effective config (the
  gotrue/rest routers thread it as `c.var.cfg`, `createAuth` is built against
  it). Secret-classed keys (`ANON_KEY`, `SERVICE_ROLE_KEY`, provider secrets,
  `SMS_ACCOUNT_SID`/`SMS_AUTH_TOKEN`) are stored AES-GCM-encrypted with
  `BETTER_AUTH_SECRET`; everything else is plaintext. `BETTER_AUTH_SECRET`
  itself is never overridable (it is the key that decrypts the rest). For the
  apikey gate, both the env value and any override are accepted so a bad/typo'd
  override cannot lock the operator out. (2026-07-23)
- Admin config surface `/admin/v1/config` (`src/admin/routes.ts`),
  service-role-gated and outside the PostgREST surface so the `config` table
  stays hidden: `GET` lists overrides (secret values redacted, only their
  presence shown), `PUT {key,value}` sets one (unknown/non-overridable keys and
  non-string values rejected 400), `DELETE /config/:key` reverts to env.
  (2026-07-23)
- Admin RLS-policy surface `/admin/v1/policies` (same service-role gate):
  `GET` lists policies (`?table=` filters), `POST` creates one
  (`{name?, table, operation, roles?, using, check}` — Postgres CREATE POLICY
  vocabulary), `PATCH /policies/:id` partially updates, `DELETE /policies/:id`
  removes. Expressions are compile-checked on write (rejects `auth.jwt()` and
  `;`), the table must be exposable, and changes take effect on the next
  `/rest/v1` request — the wire replacement for hand-running SQL against
  `rest_policy`. (2026-07-23)
- e2e: `test/e2e/auth/config.test.ts` (admin config gating, secret redaction,
  validation, live-override-takes-effect, revert-on-delete),
  `test/e2e/rest/policies.test.ts` (policy CRUD, validation, live effect on
  `/rest/v1`) and
  `test/e2e/rest/hardening.test.ts` (select-alias injection and over-deep logic
  tree rejected, no SQLite internals leaked). (2026-07-23)
- PostgREST-compatible data REST surface at `/rest/v1/:table`
  (`src/rest/`): `supabase-js .from()` works unmodified against any table
  created by the developer's own D1 migrations (tables discovered at
  runtime via PRAGMA introspection; Flares-internal tables stay hidden —
  PGRST205). Supports vertical filtering with aliases, one-level resource
  embeds in both directions (FK-discovered, correlated JSON subqueries),
  filters `eq,neq,gt,gte,lt,lte,like,ilike,is,in` with `not.` and
  `or=`/`and=` logic trees, `order`, `limit`/`offset`,
  `Prefer: count=exact` + `Content-Range`, `.single()`/`.maybeSingle()`
  (406 PGRST116), bulk insert, upsert (`Prefer: resolution=*` +
  `on_conflict`), update, delete, `Prefer: return=representation`, and
  PostgREST error envelopes (`{code, details, hint, message}` with
  PGRST/SQLSTATE codes). `/rpc/*` answers PGRST202 (no SQL functions on
  D1). New env var `REST_MAX_ROWS` caps rows per GET (default 1000).
  (2026-07-23)
- Emulated row-level security for `/rest/v1`: policies live in the new
  `rest_policy` table (migration `0006`) as SQL USING/CHECK expressions
  over the table's columns plus `auth.uid()`/`auth.role()`/`auth.email()`,
  bound server-side from the verified JWT. Postgres semantics: no policy =
  deny, multiple policies OR together, WITH CHECK falls back to USING,
  `service_role` bypasses RLS, anon/authenticated/custom roles resolved
  from the static keys or the access token's `role` claim. Writes that
  violate WITH CHECK are rejected with `42501` before anything is written.
  (2026-07-23)
- e2e: `test/e2e/rest/rest.test.ts` — 37 checks covering CRUD, RLS per
  role, filters, pagination, count, embeds (including RLS inside embeds),
  upsert, and error shapes; fixtures provisioned through
  `wrangler d1 execute` like real developer migrations. `helpers.ts` gains
  `SERVICE`/`serviceClient()`. The coverage harness runs the rest suite too
  (it exports `FLARES_WRANGLER_CONFIG`/`FLARES_D1_PERSIST` so the fixtures
  land in its isolated D1 state) — without it the new `src/rest/` lines sat
  uncovered and dragged total line coverage to 56%. (2026-07-23)
- Sign in with Apple: `apple` joins `SOCIAL_PROVIDERS` — web OAuth flow
  (`signInWithOAuth({provider: "apple"})`, Apple's `form_post` callback is
  handled by better-auth's `/auth/v1/callback/apple`) and native sign-in
  (`signInWithIdToken({provider: "apple"})`). Configured via
  `APPLE_CLIENT_ID` (comma-separated: Services ID first, app bundle ids
  accepted as ID-token `aud`) and `APPLE_CLIENT_SECRET` (the pre-generated
  ES256 client-secret JWT, as in `GOTRUE_EXTERNAL_APPLE_SECRET`).
  `/settings` advertises `external.apple` when configured. e2e: authorize
  redirect + forged-ID-token checks. (2026-07-22)
- `POST /token?grant_type=id_token` — native sign-in
  (`signInWithIdToken()`): verifies a Google ID token (issuer, audience,
  signature against Google's JWKS, nonce) and returns a session.
  `GOOGLE_CLIENT_ID` may now be comma-separated so native app client ids are
  accepted as `aud`, mirroring `GOTRUE_EXTERNAL_GOOGLE_CLIENT_ID`. GitHub
  issues no ID tokens and is refused, like real GoTrue. (2026-07-22)
- Secure password change: `GET /reauthenticate` sends a nonce to the user's
  email (or phone, with `message_id` in the response), and with
  `SECURITY_UPDATE_PASSWORD_REQUIRE_REAUTHENTICATION="true"` a password
  change on a session older than 24 hours must present that nonce
  (`updateUser({password, nonce})`). Error shapes match GoTrue:
  `reauthentication_needed` (400), `reauthentication_not_valid` (422).
  The reauthentication email is code-only — the nonce is redeemable only
  through `PUT /user`, never `/verify` or `/resend`. (2026-07-22)
- e2e: reauthentication flow (including the revoked-session nonce path and a
  spent-nonce replay), id_token grant error surface, phone-change
  confirmation flow, identity-link authorize redirect. 165 checks total.
  (2026-07-22)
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

### Security
- `/rest/v1` identifier injection closed: `select` aliases are now validated as
  plain identifiers in the parser, and `quote()` (`src/rest/sql.ts`) doubles any
  embedded `"` so no caller-chosen token can break out of a quoted identifier.
- `/rest/v1` no longer forwards raw D1/SQLite error text to clients: an
  unexpected fault is logged server-side and answered with a generic `XX000`
  body (`src/rest/errors.ts`).
- `/rest/v1` `or=`/`and=` logic trees are capped at 10 levels of nesting
  (`src/rest/parser.ts`), so a crafted query cannot recurse the parser into a
  stack overflow.
- Online brute force bounded: password sign-in (`/token?grant_type=password`),
  OTP/token verification (`/verify`), and MFA code checks
  (`/factors/:id/verify`) now pass through `enforceRateLimit` (10 attempts per
  5-minute window, per identity and per client IP).
- MFA factor management (`POST`/`DELETE /factors`) requires an `aal2` session
  once the user has any verified factor, so a stolen `aal1` token cannot strip a
  victim's second factor.
- Access-token verification pins the signing algorithm to `ES256`
  (`src/lib/jwt.ts`), removing an algorithm-confusion path.
- CORS no longer reflects an arbitrary `Origin` while `credentials` is enabled:
  with `ALLOWED_ORIGINS="*"` the literal wildcard is returned (which browsers
  refuse to pair with credentials); an explicit allow-list still reflects only
  its members (`src/index.ts`).

### Changed
- The e2e suite is split, converted to TypeScript and moved onto the
  built-in `node:test` runner: `test/e2e.mjs` (one ~1110-line file) became
  `test/e2e/helpers.ts` (shared harness; `check()` maps each check to a
  node:test subtest) and 17 per-feature `test/e2e/auth/*.test.ts` suites —
  run natively by Node ≥ 23, no build step, no test-framework dependency.
  `pnpm test:e2e` = `node --test --test-concurrency=1` over the suite glob;
  a single suite runs with `node --test test/e2e/auth/<name>.test.ts`.
  `test/oauth-live.mjs` moved to `test/e2e/auth/oauth-live.ts` (standalone,
  outside the glob). Suites are independent (each creates its own users);
  two formerly-separate recovery users were merged, so the count is 164
  checks (coverage unchanged). `pnpm typecheck` now also checks the tests
  via `test/tsconfig.json` (`@types/node` added). (2026-07-22)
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
