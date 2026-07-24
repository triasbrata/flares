# PROJECT_MAP.md — Flares source map

Flares: single-project Supabase replacement on Cloudflare Workers (one
deployed service = one project). Current surface: GoTrue-compatible auth +
PostgREST-compatible data REST (`/rest/v1`) with emulated RLS.

Retrieval-oriented map of the codebase. One section per file: purpose, key
exports, and the concepts/keywords it owns. Keep in sync with every change
(see CLAUDE.md "Mandatory documentation rule").

Stack: Cloudflare Workers · Hono 4 · better-auth 1.6 · drizzle-orm (D1/SQLite)
· jose (JWT) · supabase-js (e2e only).

---

## Entry & core

### `src/index.ts` (~105 lines)
Worker entry. Hono app wiring: CORS middleware (from `ALLOWED_ORIGINS`; with
`"*"` the literal wildcard is returned rather than a reflected origin, since
`credentials` is enabled), a `/auth/v1/*` middleware that resolves config
overrides once (`resolveConfig`) and injects `cfg`/`auth` into context vars,
API-key gate (`requireApiKey`, accepts env or config-override keys) over
`/auth/v1/*`, mounts the `rest` router at `/rest/v1`, the `admin` router at
`/admin/v1`, and the `gotrue` router at `BASE_PATH`. `app.onError` picks the
error envelope by path: PostgREST body under `/rest/v1`, GoTrue body elsewhere
(Hono ignores a sub-app's own onError once mounted with `.route()`). Also
serves `GET /health`, `GET /auth/v1/health`, `GET /auth/v1/settings` (from the
effective `cfg`). Default export = Worker fetch handler.
Keywords: entrypoint, middleware, CORS, apikey gate, config resolution, route mounting.

### `src/auth.ts` (~175 lines)
better-auth factory. Exports: `BASE_PATH` (`/auth/v1`), `SOCIAL_PROVIDERS`
(`apple`, `google`, `github`), `SocialProvider`, `enabledProviders(env)`
(`GOOGLE_CLIENT_ID` / `APPLE_CLIENT_ID` may be comma-separated: first id
drives the web OAuth flow, all are acceptable `aud`s for native ID-token
sign-in; `APPLE_CLIENT_SECRET` is the pre-generated ES256 client-secret JWT,
as in GoTrue),
`createDb(env)` (drizzle over D1), `createAuth(env)`, types `Auth`, `Db`.
**Built per request** — D1 only works in fetch scope; never module-scope this.
Configures better-auth plugins (JWT/jwks, anonymous, phone), secret, providers.
JWT claims use `parseJson` from `src/lib/json.ts`.
Keywords: better-auth config, drizzle client, social provider registry.

### `src/env.d.ts` (~60 lines)
`Env` interface — every binding and env var, each with a doc comment.
Bindings: `DB` (D1), `EMAIL?` (send_email). Secrets: `BETTER_AUTH_SECRET`,
`ANON_KEY`, `SERVICE_ROLE_KEY`, `GOOGLE_CLIENT_ID/SECRET`,
`GITHUB_CLIENT_ID/SECRET`, `APPLE_CLIENT_ID/SECRET`,
`SMS_ACCOUNT_SID/AUTH_TOKEN/FROM`. Vars:
`GOTRUE_URL`, `JWT_ISS`, `JWT_AUD`, `JWT_EXP`, `ALLOWED_ORIGINS`,
`MAILER_AUTOCONFIRM`, `DISABLE_SIGNUP`, `ENABLE_ANONYMOUS`, `ENABLE_PHONE`,
`MAILER_BACKEND`, `MAILER_FROM`, `MAILER_FROM_NAME`, `SITE_URL`,
`ADDITIONAL_REDIRECT_URLS`, `OTP_EXPIRY_MINUTES`, `SMS_BACKEND`,
`SECURITY_UPDATE_PASSWORD_REQUIRE_REAUTHENTICATION` (secure password change),
`REST_MAX_ROWS` (cap on rows per `/rest/v1` GET, default 1000).
Every var here except `BETTER_AUTH_SECRET` can be overridden at runtime from
the `config` table without a redeploy (see `src/lib/config.ts`).
Keywords: environment variables, bindings, configuration.

## GoTrue layer (`src/gotrue/`)

Layered **handler → service → repository** (see CLAUDE.md "Architecture
rules"): `routes.ts` registers routes and builds the per-request container;
`handlers/` parse HTTP and call services; `services/` hold business logic
behind `I*Service` interfaces; `repositories/` own all drizzle/D1 access
behind `I*Repository` interfaces. `container.ts` wires them per request.

### `src/gotrue/routes.ts` (~90 lines)
Route registration only. Exports the `gotrue` Hono router. Middleware builds
`db`/`cfg`/`auth` (reusing app-level values when mounted under `src/index.ts`)
plus the DI container (`buildContainer`) into `c.var.svc`; routes register
the handler functions directly (they read `c.var.svc` per call).
Route table:

| Method | Path | Purpose |
| --- | --- | --- |
| POST | `/signup` | email/password, phone, or anonymous signup |
| POST | `/token` | grant_type=password \| refresh_token \| pkce \| id_token |
| GET | `/user` | current user from bearer token |
| PUT | `/user` | update email/phone/password/metadata (+`nonce` for secure password change) |
| GET | `/reauthenticate` | send a password-change nonce to email/phone |
| POST | `/otp` | magic link, email OTP, phone SMS OTP |
| POST | `/recover` | password recovery email |
| POST | `/resend` | re-send signup/email-change/phone confirmation |
| POST | `/verify` | token-hash / OTP code verification (returns session) |
| GET | `/verify` | link-click verification (302 redirect with fragment) |
| GET | `/authorize` | start social OAuth flow (redirects to provider) |
| GET | `/callback` | provider redirect back; exchanges auth code |
| POST | `/logout` | revoke session; honours `scope` global/local/others |
| POST | `/factors` | enroll TOTP factor (MFA) |
| POST | `/factors/:factorId/challenge` | create MFA challenge |
| POST | `/factors/:factorId/verify` | verify TOTP code → aal2 session |
| DELETE | `/factors/:factorId` | unenroll factor |
| GET | `/user/identities/authorize` | start identity-link OAuth flow |
| DELETE | `/user/identities/:identityId` | unlink identity |

`grant_type=id_token` verifies a native SDK's ID token through better-auth
(`signInSocial({idToken})`) — Google and Apple work, GitHub has no ID tokens
and is refused.
Keywords: endpoints, routing, DI container wiring.

### `src/gotrue/container.ts` (~95 lines)
Per-request DI container. Exports: `GotrueContainer` (interface: `cfg`,
`auth`, `users`, `sessions`, `otp`, `mfa`, `oauth`, `verification`,
`rateLimit` — all typed as `I*Service`), `buildContainer(db, cfg, auth)`,
`GotrueVars`/`GotrueHonoEnv`/`GotrueContext` (Hono typing). Mail/SMS backends
are injected as thunks so a misconfigured backend only fails requests that
actually send.
Keywords: dependency injection, container, per-request wiring.

### `src/gotrue/handlers/` (one file per route area, one function per endpoint)
HTTP layer: parse request, enforce request-shaped validation, call services,
shape the response. No DB access, no business rules. Handlers are stateless
exported functions `(c: GotrueContext) => Response` that read the container
from `c.var.svc` per call.
- `http.ts` — `clientIp(c)`, `pathParam(c, name)`, `readJson<T>(c)`
  (malformed body → `{}`).
- `signup.handler.ts` — `signUp`: POST /signup (email/phone/anonymous
  branching).
- `token.handler.ts` — `token`: POST /token, all four grant types.
- `user.handler.ts` — `getUser`/`updateUser`/`reauthenticate`: GET/PUT /user,
  GET /reauthenticate.
- `otp.handler.ts` — `requestOtp`/`recover`/`resend`: POST /otp, /recover,
  /resend (anti-enumeration 200s).
- `verify.handler.ts` — `verifyPost`/`verifyGet`: POST/GET /verify (GET:
  fragment redirect + error fragment mapping).
- `oauth.handler.ts` — `oauthAuthorize`/`oauthCallback`: GET /authorize,
  GET /callback.
- `logout.handler.ts` — `logout`: POST /logout (scope global/local/others,
  always 204).
- `mfa.handler.ts` — `enrollFactor`/`challengeFactor`/`verifyFactor`/
  `removeFactor`: /factors enrol/challenge/verify/unenrol.
- `identity.handler.ts` — `identityAuthorize`/`identityUnlink`: GET
  /user/identities/authorize, DELETE /user/identities/:identityId.
Keywords: handlers, HTTP parsing, request validation, response shaping.

### `src/gotrue/services/` (business logic, `I*Service` interfaces)
- `session.service.ts` (~330 lines) — `GotrueSession` wire shape,
  `SessionService`: `issueSession`, `rotateSession` (refresh rotation with
  reuse detection / family kill), `startSession`, `revokeSession`,
  `revokeUserSessions` (logout scopes), `getSessionRow`, `elevateAal2`,
  `signInEmailPassword`, `signInPhonePassword` (checks the credential
  directly — the stored address is synthetic), `signInWithIdToken`,
  `resolveFromHeaders`. Access tokens signed via better-auth jwks; claims
  include `aal`, `session_id`, `amr`.
- `otp.service.ts` (~200 lines) — `OTP_TYPES`, `OtpType` (also covers
  `reauthentication`, deliberately outside `OTP_TYPES` so `/verify` and
  `/resend` refuse it), `isOtpType`, `Channel`, `normalizeIdentifier`,
  `OtpService`: `issueOtp` (hash-only storage, invalidates older tokens,
  delivers via injected mailer/SMS thunks), `consumeOtp` (single-use,
  timing-safe, expiry via `OTP_EXPIRY_MINUTES`).
- `user.service.ts` (~330 lines) — `UserService`: `loadUser`, `userResponse`
  (user + identities + factors), `findByEmail`/`findByPhone`,
  `stampGotrueColumns` (the GoTrue-only columns better-auth marks
  `input: false`), `mergeUserMetadata`, `parkEmailChange`/`parkPhoneChange`
  (address switch waits for /verify), `setPassword` (recovery-safe, via
  better-auth's hasher), `requireReauthentication` (nonce check; sessions
  younger than 24h exempt), `signUpAnonymous`, `signUpEmail`,
  `createPhoneUser`, `createPasswordlessUser`, `unlinkIdentity` (refuses to
  strand the account).
- `verification.service.ts` (~110 lines) — `VerificationService.verifyAndStart`:
  consume token → confirm email/phone, apply parked email/phone change →
  start + issue session. Shared by POST and GET /verify.
- `oauth.service.ts` (~200 lines) — `isSocialProvider`, `OauthService`:
  `providerEnabled`, `startFlow`, `loadFlow`, `attachAuthCode`,
  `markConsumed`, `exchangeAuthCode` (PKCE verify + one-shot claim),
  `providerAuthorizeUrl`, `linkAuthorizeUrl`. Flow: `/authorize` creates row
  + redirects to provider → `/callback` attaches code → client exchanges via
  `/token?grant_type=pkce`. Apple's provider callback arrives as a
  cross-site POST (`form_post`); better-auth's own `/callback/apple` route
  handles it before redirecting into GoTrue's `/callback`.
- `mfa.service.ts` (~200 lines) — `GotrueFactor`, `toGotrueFactor`,
  `MfaService`: `listFactors`, `enrollTotp` (secret + otpauth URI),
  `loadFactor` (ownership baked in), `createChallenge`, `verifyChallenge`
  (one-shot claim, marks factor verified), `deleteFactor`,
  `requireAal2ForFactorChange`.
- `ratelimit.service.ts` (~80 lines) — `RateLimitService`: GoTrue-surface
  rate-limit policies (`limitEmailSend` 30/h, `limitVerify` 30/5min —
  GoTrue's `GOTRUE_RATE_LIMIT_VERIFY` default,
  `limitSmsSend` 10/h, `limitEmailChange` 5/h; identity + IP pairwise) over
  the shared limiter in `src/lib/ratelimit.ts`.
Keywords: services, business logic, session rotation, OTP, MFA, OAuth flow,
rate-limit policy.

### `src/gotrue/repositories/` (all drizzle/D1 access, `I*Repository` interfaces)
One class per table/aggregate, constructor takes `Db`; no business logic.
- `user.repository.ts` — `user` table: `findById`, `findByEmail` (lowercased),
  `findByPhone` (E.164), `update`, `updateByPhone`. Exports `UserRow`,
  `UserPatch`.
- `session.repository.ts` — `session`: `findById`, `findByToken`,
  `listByUser`, `setAal`, `delete`.
- `refresh-token.repository.ts` — `refresh_token`: `insert`, `findByToken`,
  `revokeBySession`, `claim` (conditional UPDATE, rotation concurrency).
- `one-time-token.repository.ts` — `one_time_token`: `insert`, `findByHash`,
  `invalidateActive`, `claim` (conditional UPDATE).
- `mfa.repository.ts` — `mfa_factor` + `mfa_challenge`: factor CRUD,
  `claimChallenge` (conditional UPDATE).
- `oauth-flow.repository.ts` — `oauth_flow`: `insert`, `findById`,
  `findByAuthCode`, `setAuthCode`, `markConsumed`, `claim` (conditional
  UPDATE).
- `account.repository.ts` — `account` reads only (`listByUser`); writes stay
  with better-auth's internal adapter, which owns the table.
Keywords: repositories, drizzle queries, D1 access, conditional claim.

### `src/gotrue/user.ts` (~120 lines)
DB row → GoTrue JSON mapping (pure). Exports: `GotrueIdentity`, `GotrueUser`,
`parseJson` (re-export from `src/lib/json.ts`), `PHONE_EMAIL_DOMAIN`
(`phone.flares.local`), `syntheticPhoneEmail`, `publicEmail`,
`toGotrueIdentity`, `toGotrueUser` (builds `app_metadata`, `user_metadata`,
`identities`, confirmation timestamps).
Keywords: user serialization, identities, synthetic email, app_metadata,
user_metadata.

### `src/gotrue/redirect.ts` (~40 lines)
`resolveRedirect(env, requested)` — validates `redirect_to` by origin against
`SITE_URL`/`GOTRUE_URL`/`ADDITIONAL_REDIRECT_URLS`, replacing (not rejecting)
anything unlisted, like GoTrue. Keywords: redirect allow-list, open redirect.

### `src/gotrue/settings.ts` (~70 lines)
Exports `Settings`, `buildSettings(env)` — payload for `GET /auth/v1/settings`
(`external` provider flags, `disable_signup`, `mailer_autoconfirm`,
`phone_autoconfirm`, `sms_provider`).
Keywords: settings endpoint, feature flags.

### `src/gotrue/errors.ts` (~70 lines)
GoTrue error contract. Exports: `GotrueErrorBody`, `OauthErrorBody`,
`GotrueError` (status + code + message), `errors` (catalog:
invalid_credentials, user_already_exists, over_request_rate_limit, …;
OAuth-envelope variants `invalidGrant`, `unsupportedGrantType`,
`invalidRequest` — the last emits GoTrue's literal `"invalid request"`),
`mapAuthError(err, {oauth?})` (better-auth APIError → GotrueError
translation), `errorResponse(c, err)`. supabase-js parses these shapes — do
not improvise.
Keywords: error codes, error responses, AuthApiError.

## REST layer (`src/rest/`)

PostgREST-compatible data surface: `supabase-js .from()` works against
`/rest/v1/:table` on any table the developer creates with their own D1
migrations. RLS is emulated (SQLite has none): policies live in the
`rest_policy` table and are compiled into every query; `service_role`
bypasses them, no policy = deny.

Layered **handler → service → repository** (see CLAUDE.md "Architecture
rules"), like `src/gotrue/`: `routes.ts` registers routes and builds the
per-request container; `handlers/` parse HTTP; `services/` orchestrate
RLS + data ops; `repositories/` own all D1 access. `parser.ts`, `sql.ts`,
`rls.ts` stay as pure modules the services call.

### `src/rest/routes.ts` (~45 lines)
Route registration only. Exports the `rest` Hono router. Middleware resolves
config, builds `auth`, the DI container (`buildRestContainer` → `c.var.svc`)
and the caller's `RestAuthContext` (`c.var.restAuth`, 401 PGRST301 when no
key). Routes: `ALL /rpc/:fn`, `GET/HEAD /:table`, `POST /:table`,
`PATCH /:table`, `DELETE /:table` — handler functions registered directly.
Keywords: PostgREST routes, routing, DI container wiring.

### `src/rest/container.ts` (~40 lines)
Per-request DI container. Exports: `RestContainer` (`cfg`, `restAuth:
IRestAuthService`, `data: IRestDataService`), `buildRestContainer(rawDb, db,
cfg, auth)` (wires `TableRepository` on the raw D1 binding, `PolicyRepository`
on drizzle, `RlsService`, `RestDataService`, `RestAuthService`),
`RestVars`/`RestHonoEnv`/`RestContext` (Hono typing).
Keywords: dependency injection, container, per-request wiring.

### `src/rest/handlers/` (one file per operation, one function per endpoint)
HTTP layer: parse query string/body/headers, call `RestDataService`, shape
the response. No D1 access, no policy logic. Stateless exported functions
reading the container from `c.var.svc` per call.
- `http.ts` — `Prefer` parsing (`parsePrefer`), `wantsSingle`
  (`Accept: vnd.pgrst.object+json`), `pathParam`, `respondRows` (`.single()`
  unwrap or 406 PGRST116), `projectRows` (vertical filtering of mutation
  representations).
- `query.handler.ts` — `readRows`: GET/HEAD (select, `Content-Range`,
  count=exact).
- `insert.handler.ts` — `insertRows`: POST (insert/bulk/upsert; body
  validation).
- `update.handler.ts` — `updateRows`: PATCH.
- `delete.handler.ts` — `deleteRows`: DELETE.
- `rpc.handler.ts` — `callRpc`: always PGRST202 (no SQL functions on D1).
Keywords: handlers, Prefer, single, Content-Range, response shaping.

### `src/rest/services/` (business logic, `I*Service` interfaces)
- `data.service.ts` (~190 lines) — `RestDataService`: `requireTable`
  (PGRST205), `select` (RLS USING + embeds resolved with the embedded
  table's own select RLS + filters + order + `REST_MAX_ROWS` cap + optional
  exact count; embeds JSON-decoded in place), `insert` (WITH CHECK per
  candidate row before writing), `update` (WITH CHECK via violating-row
  count), `remove`. Assembles SQL through `sql.ts` builders, executes
  through `TableRepository`.
- `rls.service.ts` (~135 lines) — `RlsService`: `policiesFor` filtering
  (operation + role, `all`/`*`/`public` matching), `usingFragment` (OR of
  applicable USING exprs; `0=1` when none — deny by default),
  `enforceInsertChecks`, `enforceUpdateChecks` (both no-ops for
  `service_role`; throw 42501 on violation). Compilation itself is pure and
  lives in `../rls.ts`.
- `rest-auth.service.ts` (~75 lines) — `RestAuthService.resolve`:
  PostgREST-style role resolution (static key → `anon`/`service_role` via
  `safeEqual`, three-segment bearer → verified JWT → its `role` claim;
  PGRST301 otherwise).
Keywords: services, RLS enforcement, role resolution, data operations.

### `src/rest/repositories/` (all D1 access, `I*Repository` interfaces)
- `table.repository.ts` — raw D1 binding: `tableInfo(name)` (PRAGMA
  `table_info` + `foreign_key_list` → columns [name, declared type,
  pk, notnull, default], pk, FKs; null for internal/missing tables),
  `all(sql, params)`, `first(sql, params)`. Deliberately bypasses drizzle —
  userland tables are discovered at runtime, not in the schema. The admin
  schema surface reuses `tableInfo`.
- `policy.repository.ts` — `rest_policy` reads via drizzle
  (`listForTable`); writes belong to the admin surface.
Keywords: repositories, PRAGMA introspection, raw D1 execution.

### `src/rest/parser.ts` (~290 lines)
PostgREST query-string grammar (the subset postgrest-js emits):
`select=` with aliases + one-level embeds, filters
(`eq,neq,gt,gte,lt,lte,like,ilike,is,in` + `not.` prefix), `or=`/`and=`
logic trees (nestable), `order=` (asc/desc, nullsfirst/nullslast),
`limit`, `offset`, `on_conflict`. Unsupported grammar (casts, deep embeds)
fails with PGRST100. Exports: `parseQuery`, `parseSelect`, types
(`ParsedQuery`, `Cond`, `SelectItem`, …).
Keywords: query grammar, filters, logic trees, vertical filtering.

### `src/rest/sql.ts` (~250 lines)
SQL generation. Identifiers validated against the introspected catalog,
values always bound — nothing user-controlled is concatenated. Exports:
`condToSql`, `filtersToSql`, `whereClause`, `selectList`, `embedToSql`
(one-level embeds as correlated JSON subqueries: to-one via parent FK →
`json_object`, to-many via child FK → `json_group_array`; embedded table's
own select RLS applies inside), `orderClause`, `buildInsert` (bulk +
`ON CONFLICT` upsert), `buildUpdate`, `buildDelete`, `assertColumn`.
Keywords: SQL builder, embeds, resource embedding, upsert, RETURNING.

### `src/rest/rls.ts` (~130 lines)
Emulated RLS — the pure compilation half (policy loading/enforcement live in
`services/rls.service.ts`, caller resolution in
`services/rest-auth.service.ts`). Exports: `RestAuthContext`,
`PolicyOperation`, `Policy`, `SqlFragment`, `bindable`, `compileExpr`
(`auth.uid()`/`auth.role()`/`auth.email()` become bound params;
`auth.jwt()` is rejected; also used by the admin policy validator),
`checkFragment` (WITH CHECK with candidate-row overlay; falls back to USING
like Postgres; throws 42501 when no usable policy).
Keywords: RLS compilation, policies, USING, WITH CHECK, auth.uid.

### `src/rest/introspect.ts` (~55 lines)
Table-exposure rules and introspection types. Exports: `isExposable`
(identifier charset + internal-table blocklist), `ColumnInfo` (name, declared
`type`, `pk`, `notnull`, `default`), `ForeignKey`, `TableInfo`. The PRAGMA
introspection itself lives in `repositories/table.repository.ts`. Internal tables (everything in drizzle
`schema`, `d1_migrations`, `sqlite_*`, `_cf_*`) are never exposed — hidden
and nonexistent tables both read as PGRST205.
Keywords: introspection types, schema cache, hidden tables.

### `src/rest/errors.ts` (~100 lines)
PostgREST error contract: `RestError` (`{code, details, hint, message}`),
`restErrors` catalog (PGRST100 parse, PGRST102 body, PGRST116 singularity,
PGRST200 relationship, PGRST202 function, PGRST205 table, PGRST301 jwt,
42703 column, 42501 RLS violation), `restErrorResponse`. postgrest-js
parses these — distinct from the GoTrue envelope.
Keywords: PostgREST errors, PGRST codes, SQLSTATE.

## Admin layer (`src/admin/`)

Layered **handler → service → repository** (see CLAUDE.md "Architecture
rules"), like `src/gotrue/` and `src/rest/`. Mounted at `/admin/v1`,
service-role-gated — deliberately outside `/rest/v1` so the `config` and
`rest_policy` tables stay hidden from the PostgREST surface. Errors use the
GoTrue envelope.

### `src/admin/routes.ts` (~60 lines)
Route registration only. Exports the `admin` Hono router. Middleware
resolves config, builds the DI container (`buildAdminContainer` →
`c.var.svc`) and enforces the service-role gate
(`AdminAuthService.requireServiceRole` on `apikey`/bearer via `bearerFrom`).
Routes: `GET/PUT /config`, `DELETE /config/:key`, `GET/POST /policies`,
`PATCH/DELETE /policies/:id`, `GET /tables`, `GET /tables/:table`.
Keywords: admin routing, service-role gate, DI container wiring.

### `src/admin/container.ts` (~40 lines)
`AdminContainer` (`auth: IAdminAuthService`, `config: IConfigService`,
`policies: IPolicyService`, `schema: ISchemaService`),
`buildAdminContainer(db, env, cfg)`,
`AdminVars`/`AdminHonoEnv`/`AdminContext` (Hono typing). ConfigService gets
the raw deployment env — `setConfig` encrypts with `BETTER_AUTH_SECRET`,
which is never overridable. SchemaService gets a `SchemaRepository` on the
raw D1 binding (`env.DB`) — userland tables are discovered at runtime, not in
the drizzle schema.
Keywords: dependency injection, container.

### `src/admin/handlers/` (one function per endpoint)
Stateless exported functions reading the container from `c.var.svc` per call.
- `config.handler.ts` — `listConfig`/`setConfig`/`removeConfig`: GET /config
  (list, secrets redacted), PUT /config (`{key,value}`), DELETE /config/:key.
- `policy.handler.ts` — `listPolicies`/`createPolicy`/`updatePolicy`/
  `removePolicy`: GET /policies[?table=], POST /policies (201),
  PATCH/DELETE /policies/:id (integer id check; 404 on missing).
- `schema.handler.ts` — `listTables`/`describeTable`: GET /tables
  (`{tables:[{name}]}`), GET /tables/:table (full introspection; 404 on
  hidden/missing).
Keywords: admin handlers, config endpoints, policy endpoints, schema
introspection.

### `src/admin/services/`
- `admin-auth.service.ts` — `AdminAuthService.requireServiceRole`: accepts
  the env `SERVICE_ROLE_KEY` or its config override (`safeEqual`); anon is
  forbidden 403.
- `config.service.ts` — `ConfigService`: `list`/`set`/`remove` with key
  validation (rejects unknown/non-overridable keys and non-string values
  400); thin policy layer over the shared store in `src/lib/config.ts`.
- `schema.service.ts` — `SchemaService` (`ISchemaService`): `listTables`
  (filters `sqlite_master` names by `isExposable`, sorts, `{name}` shape),
  `describeTable` (reuses the REST `TableInfo` → wire shape: `columns`
  [`name`,`type`,`pk`,`notnull`,`default`], `primaryKey`, `foreignKeys`
  [`column`,`references:{table,column}`]; 404 `table_not_found` when the
  table is hidden/missing). Exports `TableSummary`, `ColumnDescription`,
  `ForeignKeyDescription`, `TableDescription`.
- `policy.service.ts` — `PolicyService`: policy body validation (operation
  enum, table must be exposable via `isExposable`, expressions
  compile-checked with `compileExpr` — `auth.jwt()` and `;` rejected) +
  CRUD returning the wire shape (`policyJson`: Postgres CREATE POLICY
  vocabulary `using`/`check`).
Keywords: admin services, service-role gate, config validation, policy
validation.

### `src/admin/repositories/`
- `policy-admin.repository.ts` — `PolicyAdminRepository`: full CRUD on
  `rest_policy` via drizzle (`list`, `insert`, `update`, `delete`, all
  `.returning()`); the REST surface's own `PolicyRepository` reads a
  narrower projection, this one owns the writes.
- `schema.repository.ts` — `SchemaRepository` (`ISchemaRepository`) on the
  raw D1 binding: `listTableNames` (`SELECT name FROM sqlite_master WHERE
  type='table'` — kept off the PostgREST surface) and `tableInfo` delegating
  to the REST `TableRepository` (reuses its PRAGMA introspection rather than
  duplicating it).
Keywords: admin repository, rest_policy CRUD, sqlite_master, schema
introspection.

## Lib (`src/lib/`)

### `src/lib/apikey.ts` (~75 lines)
`requireApiKey(exempt)` middleware — requires `apikey` header (or bearer) to
equal `ANON_KEY` or `SERVICE_ROLE_KEY`; accepts both the env value and any
config-table override of each (so a bad override cannot lock the gate); exempt
list for public paths (jwks, callbacks, health). Also exports `safeEqual`
(constant-time compare, reused by the REST role resolver and the admin gate).
Keywords: apikey, anon key, service role.

### `src/lib/config.ts` (~215 lines)
Runtime configuration overrides. `CONFIG_KEYS` (every `Env` tunable except
`BETTER_AUTH_SECRET`), `SECRET_KEYS` (encrypted-at-rest subset), `isConfigKey`,
`isSecretKey`, `encryptValue`/`decryptValue` (AES-GCM keyed on
`BETTER_AUTH_SECRET`), `resolveConfig(env, db)` (overlay overrides onto env,
once per request), `setConfig`/`deleteConfig`/`listConfig` (secret values
redacted in the listing). Reads/writes the `config` table.
Keywords: runtime config, overrides, encryption, no-redeploy settings.

### `src/lib/jwt.ts` (~60 lines)
`AccessTokenClaims` (incl. `aal`), `bearerFrom(header)`,
`requireClaims(auth, header)` (bearer parse + verify, 401 on failure — the
guard every authenticated handler uses), `verifyAccessToken(auth, token)` —
verifies against the jwks via jose with the signing algorithm pinned to
`ES256`. Keywords: bearer token, JWT verification.

### `src/lib/json.ts` (~15 lines)
`parseJson(value)` — JSON object column parser, `{}` on null/invalid. Single
source of truth for `src/auth.ts` and `src/gotrue/user.ts`.
Keywords: JSON parsing, metadata columns.

### `src/lib/encoding.ts` (~25 lines)
`base64UrlEncode(bytes)`, `randomToken()` (32B base64url — refresh tokens),
`randomHexId()` (32B hex — OAuth flow ids / auth codes).
Keywords: base64url, random tokens, encoding.

### `src/lib/totp.ts` (~135 lines)
RFC 6238 TOTP from scratch (WebCrypto HMAC-SHA1). Exports: `generateSecret`,
`base32Encode`, `base32Decode`, `generateTotp`, `verifyTotp` (±1 window),
`totpUri` (otpauth:// for QR). Keywords: TOTP algorithm, base32, otpauth URI.

### `src/lib/mailer.ts` (~95 lines)
`MailPayload`, `Mailer`, `createMailer(env)` — `console` backend (logs, e2e
reads codes from dev log) or `cloudflare` (EMAIL send_email binding),
`renderOtpEmail` (reauthentication mail is code-only — its nonce has no
verify link). Keywords: email delivery, mail backend, Email Sending.

### `src/lib/sms.ts` (~70 lines)
`Sms`, `createSms(env)` — `console` or `twilio` backend, `renderSmsBody`,
`normalizePhone`, `isValidPhone` (E.164-ish). Keywords: SMS delivery, Twilio,
phone normalization.

### `src/lib/ratelimit.ts` (~60 lines)
D1-backed fixed-window rate limiting on `rate_limit` table.
`RateLimitRule`, `consumeRateLimit`, `enforceRateLimit` (throws
`over_request_rate_limit`). Keywords: rate limit, throttling, abuse.

## Data

### `src/db/schema.ts` (~280 lines)
Drizzle schema — single source of truth. Tables:

| Table | Purpose |
| --- | --- |
| `user` | users, incl. GoTrue columns (phone, confirmed_at, metadata, aal) |
| `session` | better-auth sessions |
| `account` | credential + social accounts = GoTrue identities |
| `verification` | better-auth internal verification store |
| `jwks` | asymmetric signing keys (private half encrypted) |
| `refresh_token` | rotating refresh tokens, reuse detection |
| `one_time_token` | hashed OTP / magic-link / recovery tokens |
| `oauth_flow` | social login flow state (PKCE) |
| `mfa_factor` | TOTP factors |
| `mfa_challenge` | MFA challenges |
| `rate_limit` | fixed-window rate limit counters |
| `rest_policy` | RLS policies for `/rest/v1` (table, operation, roles, USING/CHECK SQL) |
| `config` | runtime `Env` overrides (key, value, `encrypted` flag); secret values AES-GCM-encrypted |

Also exports combined `schema` object for drizzle.
Keywords: database schema, tables, columns, D1, SQLite.

### `migrations/`
Generated D1 migrations, applied in order: `0000_init`, `0001_otp`,
`0002_gaps`, `0003_oauth`, `0004_phone`, `0005_mfa`,
`0006_short_naoko` (rest_policy), `0007_condemned_susan_delgado` (config).
`meta/` = drizzle-kit
journal/snapshots. Never edit applied migrations — add new ones via
`pnpm db:generate`. Keywords: migrations, drizzle-kit.

## Test & tooling

### `test/e2e/` (TypeScript on `node:test`, run natively by Node ≥ 23)
The only test suite — driving the server through real
`supabase-js` (wire compatibility is the point). Reads OTP codes from the
`wrangler dev` log tail. Run: `pnpm dev` + `pnpm test:e2e` (which is
`node --test --test-concurrency=1 "test/e2e/auth/*.test.ts" "test/e2e/rest/*.test.ts"`;
one suite: `node --test test/e2e/<area>/<name>.test.ts`). Concurrency is pinned to 1 —
suite files run as separate processes and would otherwise hit local D1
concurrently.

- `helpers.ts` — shared harness: `client()` (supabase-js with a synthetic
  `cf-connecting-ip` per process, for rate-limit isolation),
  `check(t, name, ok, detail?)` (one check = one node:test subtest; a
  failure marks the suite failed but the flow continues), dev-log inbox
  readers (`latestCodeFor`, `latestSmsFor`, `latestMailBlockFor`), JWT
  decoders (`claimsOf`, `headerOf`), independent `totpNow`, `BASE_URL`,
  `ANON`, `LOG`, `RUN_HEADERS`, `FLOOD_HEADERS`.
- `auth/*.test.ts` — one suite per feature area (one top-level `test()`
  driving a realistic flow), each creating its own users:
  `signup-password` (signup, password grant, token shape, JWKS, getUser),
  `refresh-rotation`, `anonymous`, `email-otp` (magic link + GET /verify),
  `password-recovery`, `password-change` (incl. reauthentication and the
  revoked-session nonce path), `email-change`, `apikey`, `rate-limit`,
  `oauth` (authorize redirect for Google and Apple — Apple asserts
  `form_post` response mode; expected client ids from `GOOGLE_CLIENT_ID` /
  `APPLE_CLIENT_ID` when set, else the `test-google-client-id` /
  `test-apple-client-id` placeholders),
  `id-token-grant` (`grant_type=id_token` error surface, incl. a forged
  Apple token),
  `redirects` (redirect_to allowlist), `pkce`, `identities`,
  `signout-scopes`, `phone` (incl. phone change + SMS reauthentication),
  `mfa-totp`, `config` (`/admin/v1/config` gating, secret redaction,
  live override + revert).
- `rest/rest.test.ts` — the `/rest/v1` suite: CRUD via `.from()`, RLS per
  role (anon deny, own-rows policies, service_role bypass, 42501 on
  spoofed writes), filters/order/pagination, count+head, single/maybeSingle,
  one-level embeds (both directions, RLS inside embeds), upsert, error
  shapes, hidden internal tables. `rest/fixtures.sql` provisions the
  userland tables + policies via `wrangler d1 execute --local` at suite
  start — the developer-migration path, not a server back door. `helpers.ts`
  additionally exports `SERVICE` + `serviceClient()`.
- `rest/hardening.test.ts` — `/rest/v1` abuse cases: select-alias injection
  rejected, over-deep `or=` trees rejected, no SQLite internals in errors.
- `rest/policies.test.ts` — `/admin/v1/policies` CRUD: gating, validation
  (operation enum, exposable table, expression compile check), live effect
  on `/rest/v1`, patch/delete incl. 404s.
- `rest/introspect.test.ts` — `/admin/v1/tables` schema introspection:
  gating (no key 401, anon 403), listing hides internal tables + shows the
  `rest/fixtures.sql` userland tables sorted, single-table describe returns
  typed columns + `primaryKey` + `foreignKeys` (project_id → e2e_projects),
  404 on hidden/missing/sqlite_* tables.

Keywords: e2e tests, supabase-js client, wire compatibility.

### `test/e2e/auth/oauth-live.ts` (standalone script)
Deliberately not named `*.test.ts`, so the `node --test` glob skips it.
Live-credential check for the social providers, run separately from the e2e
suite (`pnpm test:oauth-live`). Per configured provider: `/settings` advertises
it, `/authorize` returns a 302 carrying the configured client id, our
`/auth/v1/callback/<provider>` redirect_uri and a state; the provider accepts
that authorize request (Google only — GitHub defers client id validation until
after login); the provider's token endpoint accepts the client id + secret and
rejects only the deliberately bogus code (`invalid_grant` for Google,
`bad_verification_code` for GitHub — dead credentials fail with
`invalid_client` / `Not Found` instead). Never drives a consent screen.
Env: `FLARES_URL`, `FLARES_ANON_KEY`, `GOOGLE_CLIENT_ID`/`_SECRET`,
`GITHUB_CLIENT_ID`/`_SECRET`. Keywords: real OAuth credentials, provider
liveness, CI secrets.

### `scripts/coverage/` (`config.mjs`, `instrument.mjs`, `run.mjs`)
Self-contained line-coverage harness: istanbul-instruments TS sources into
`.cov-build/`, serves them from own `wrangler dev` on port 8901 with isolated
D1 state (`.wrangler/cov-state`), runs the full e2e suite (auth + rest globs)
against it, drains counters over HTTP into `coverage/`. Exports
`FLARES_WRANGLER_CONFIG` + `FLARES_D1_PERSIST` so the rest suite's
`wrangler d1 execute` fixtures target the coverage server's state, not the
default dev state. Exists because workerd exposes no V8 coverage hook.
Keywords: coverage, istanbul, instrumentation.

### `.github/workflows/`
- `ci.yml` — push to `main`, every PR, manual. Three jobs: `typecheck`;
  `e2e` (writes a placeholder `.dev.vars`, migrates local D1, backgrounds
  `pnpm dev` on :8787 with its log at `/tmp/wd.log` where the suite expects
  it, runs `pnpm test:e2e`); `coverage` (`pnpm test:coverage`, fails under a
  78% line floor, uploads `coverage/` as an artifact).
- `oauth-live.yml` — push to `main` and manual only, deliberately **not**
  `pull_request`: that trigger runs the workflow file as written in the PR,
  so a same-repo branch could rewrite the steps to print the credentials.
  Runs under the `oauth-live` environment (add required reviewers there to
  gate it) with `permissions: {}`, and skips itself when no credentials are
  configured. Runs `pnpm test:oauth-live` against a Worker booted with the
  real credentials. Secrets (repository or `oauth-live` environment):
  `OAUTH_GOOGLE_CLIENT_ID`/`_SECRET`, `OAUTH_GITHUB_CLIENT_ID`/`_SECRET`
  (the `OAUTH_` prefix is required — GitHub rejects secret names starting
  with `GITHUB_`). Both OAuth apps must register
  `http://localhost:8787/auth/v1/callback/<provider>` as a redirect URI.
Keywords: CI, GitHub Actions, OAuth secrets.

## Config files

- `wrangler.jsonc` — Worker config: D1 binding `DB` (`flares-auth`,
  `database_id` REPLACE_ME placeholder), nodejs_compat, observability, public
  vars, commented `send_email` binding.
- `.dev.vars.example` — template for local secrets.
- `drizzle.config.ts` — drizzle-kit: schema path, `migrations/` out dir.
- `tsconfig.json`, `pnpm-workspace.yaml` — TS + pnpm setup. `tsconfig.json`
  covers `src/` (workers-types); `test/tsconfig.json` covers the e2e suite
  with `@types/node` — `pnpm typecheck` runs both.
