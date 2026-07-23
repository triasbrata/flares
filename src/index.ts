import { Hono } from "hono";
import { cors } from "hono/cors";

import { BASE_PATH, createAuth, createDb, type Auth } from "./auth";
import { admin } from "./admin/routes";
import type { Env } from "./env";
import { errorResponse } from "./gotrue/errors";
import { requireApiKey } from "./lib/apikey";
import { resolveConfig } from "./lib/config";
import { gotrue } from "./gotrue/routes";
import { buildSettings } from "./gotrue/settings";
import { restErrorResponse } from "./rest/errors";
import { rest } from "./rest/routes";

type Vars = { auth: Auth; cfg: Env };

const app = new Hono<{ Bindings: Env; Variables: Vars }>();

app.use(
  "*",
  cors({
    origin: (origin, c) => {
      const allowed = (c.env.ALLOWED_ORIGINS ?? "*").trim();
      // credentials:true is set below, so a reflected arbitrary origin would let
      // any site make credentialed requests (the /callback flow rides a
      // better-auth cookie). With "*" the wildcard is returned literally, which
      // browsers refuse to pair with credentials — exactly the intended block.
      // A real allow-list still reflects only its members.
      if (allowed === "*") return "*";
      const list = allowed.split(",").map((s: string) => s.trim());
      return origin && list.includes(origin) ? origin : null;
    },
    allowMethods: ["GET", "POST", "PUT", "DELETE", "OPTIONS"],
    // supabase-js sends apikey + x-client-info on every call; omitting either
    // from the allow-list makes the browser reject the preflight.
    allowHeaders: [
      "authorization",
      "apikey",
      "content-type",
      "x-client-info",
      "x-supabase-api-version",
    ],
    exposeHeaders: ["x-supabase-api-version"],
    credentials: true,
    maxAge: 86400,
  }),
);

app.use(`${BASE_PATH}/*`, async (c, next) => {
  // Resolve config overrides once for the whole GoTrue surface, then build auth
  // against the effective env. Downstream (the apikey gate, /settings, the
  // gotrue sub-router) reads c.var.cfg so a panel change lands without redeploy.
  const cfg = await resolveConfig(c.env, createDb(c.env));
  c.set("cfg", cfg);
  c.set("auth", createAuth(cfg));
  await next();
});

// Exempt paths, and why each has to be:
//   .well-known  JWKS must stay public — anything verifying a token reads it
//   health       uptime probes hold no key
//   verify       emailed links are opened by a browser, which sends no apikey
app.use(
  `${BASE_PATH}/*`,
  requireApiKey([
    `${BASE_PATH}/.well-known`,
    `${BASE_PATH}/health`,
    `${BASE_PATH}/verify`,
  ]),
);

// Hono runs the app-level error handler for sub-routers too (a sub-app's own
// onError is bypassed when mounted with .route()), so the envelope is picked
// by path: PostgREST body under /rest/v1, GoTrue body everywhere else.
app.onError((err, c) => {
  const path = new URL(c.req.url).pathname;
  if (path.startsWith("/rest/v1")) return restErrorResponse(c, err);
  return errorResponse(c, err);
});

app.get("/health", (c) => c.json({ status: "ok" }));

app.get(`${BASE_PATH}/health`, (c) =>
  c.json({ version: "flares", name: "GoTrue", description: "GoTrue-compatible auth" }),
);

app.get(`${BASE_PATH}/settings`, (c) => c.json(buildSettings(c.var.cfg ?? c.env)));

// Admin config surface. Service-role-gated in its own router (src/admin), so
// it sits outside the GoTrue apikey middleware — like /rest/v1 below.
app.route("/admin/v1", admin);

// PostgREST-shaped data endpoints (supabase-js `.from()`), RLS-enforced.
// The router does its own key/JWT gating and emits PostgREST error bodies,
// so it sits outside the GoTrue apikey middleware above.
app.route("/rest/v1", rest);

// GoTrue-shaped endpoints. Registered before the better-auth fallback so they
// take precedence on any overlapping path.
app.route(BASE_PATH, gotrue);

/**
 * Fallback to better-auth's own router. This is what serves
 * `/auth/v1/.well-known/jwks.json` (jwt plugin) plus every better-auth native
 * route. GoTrue-shaped routes are registered above and therefore win.
 */
app.all(`${BASE_PATH}/*`, (c) => c.var.auth.handler(c.req.raw));

export default app;
