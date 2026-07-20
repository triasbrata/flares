import { Hono } from "hono";
import { cors } from "hono/cors";

import { BASE_PATH, createAuth, type Auth } from "./auth";
import type { Env } from "./env";
import { errorResponse } from "./gotrue/errors";
import { requireApiKey } from "./lib/apikey";
import { gotrue } from "./gotrue/routes";
import { buildSettings } from "./gotrue/settings";

type Vars = { auth: Auth };

const app = new Hono<{ Bindings: Env; Variables: Vars }>();

app.use(
  "*",
  cors({
    origin: (origin, c) => {
      const allowed = (c.env.ALLOWED_ORIGINS ?? "*").trim();
      if (allowed === "*") return origin ?? "*";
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
  c.set("auth", createAuth(c.env));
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

app.onError((err, c) => errorResponse(c, err));

app.get("/health", (c) => c.json({ status: "ok" }));

app.get(`${BASE_PATH}/health`, (c) =>
  c.json({ version: "flares", name: "GoTrue", description: "GoTrue-compatible auth" }),
);

app.get(`${BASE_PATH}/settings`, (c) => c.json(buildSettings(c.env)));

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
