# Flares

A Supabase replacement built entirely on Cloudflare. One deployed Flares
service serves exactly one project — the equivalent of a single Supabase
project, with isolation done at the deployment level (own Worker, own D1
database, own secrets) rather than multi-tenancy.

The surface implemented so far is auth: a GoTrue-compatible server on
Cloudflare Workers, backed by D1. The wire format is Supabase's:
`@supabase/supabase-js` talks to it unmodified, so an existing client only
needs its URL pointed here. Internally it is
[better-auth](https://better-auth.com) behind a [Hono](https://hono.dev) router
that maps GoTrue's `/auth/v1/*` surface onto it. Future surfaces (database
REST, storage, realtime) follow the same rule: Supabase's wire format on
Cloudflare primitives.

## What works

| Area | Endpoints |
| --- | --- |
| Email + password | `POST /signup`, `POST /token?grant_type=password`, `POST /logout` |
| Refresh | `POST /token?grant_type=refresh_token` |
| Magic link / email OTP | `POST /otp`, `POST /verify`, `GET /verify`, `POST /resend` |
| Password recovery | `POST /recover` |
| Phone | phone signup, phone OTP, phone change (SMS) |
| Anonymous | `POST /signup` with no credentials |
| User | `GET /user`, `PUT /user`, identities list/unlink |
| Social | `GET /authorize`, `GET /callback` (Google, GitHub) |
| MFA (TOTP) | `POST /factors`, challenge, verify, unenroll — issues `aal2` tokens |
| Metadata | `GET /settings`, `GET /health`, `GET /.well-known/jwks.json` |

Tokens are asymmetric JWTs; the signing keys live in the `jwks` table and are
published at `/auth/v1/.well-known/jwks.json`.

## Running locally

```sh
pnpm install
cp .dev.vars.example .dev.vars   # fill in BETTER_AUTH_SECRET, ANON_KEY, SERVICE_ROLE_KEY
pnpm db:migrate:local
pnpm dev
```

`wrangler.jsonc` ships with `database_id: "REPLACE_ME"`. For a real deployment,
run `wrangler d1 create flares-auth` and paste the id it prints.

Mail and SMS default to the `console` backends, which print the message to the
dev log instead of sending it. Switch `MAILER_BACKEND` to `cloudflare` (after
`wrangler email sending enable <domain>`) or `SMS_BACKEND` to `twilio` for real
delivery.

## Tests

```sh
pnpm test:e2e        # against a running `wrangler dev`
pnpm test:coverage   # same suite, with line coverage
```

`test/e2e/` (TypeScript on the built-in `node:test` runner, run natively by
Node — one suite per feature area under `auth/`) drives the server through
the real `supabase-js` client and never
reaches into server internals — the point is wire compatibility, so anything the
suite cannot do through the client is something a Supabase app could not do
either. It reads emailed and texted codes back out of the dev log, the same path
an inbox would take.

`pnpm test:coverage` is self-contained: it instruments the TypeScript sources
with istanbul, serves them from its own `wrangler dev` on port 8901 with an
isolated D1 state directory, runs the suite against that, and drains the
counters over HTTP into `coverage/`. Nothing is left running and no committed
file changes. workerd exposes no V8 coverage hook, which is why the coverage is
source-instrumented rather than collected by `c8`.

Latest run: **79.7% of lines**, 134 checks passing. The uncovered remainder is
almost entirely the paths that need a third party — the OAuth callback exchange,
identity linking, and the Cloudflare/Twilio delivery backends.

## Layout

```
src/index.ts       Hono app: CORS, API-key gate, route mounting
src/auth.ts        better-auth instance, built per request (D1 needs fetch scope)
src/gotrue/        GoTrue-shaped handlers, request/response mapping
src/lib/           JWT, TOTP, rate limiting, mail and SMS backends
src/db/schema.ts   drizzle schema, GoTrue columns included
migrations/        D1 migrations
```
