/**
 * PostgREST-shaped REST surface: /rest/v1/:table with RLS, the wire format
 * supabase-js' `.from()` speaks. Route registration only — request parsing in
 * `handlers/`, business logic in `services/`, D1 access in `repositories/`
 * (handler → service → repository, see CLAUDE.md "Architecture rules").
 * Grammar: parser.ts; SQL assembly: sql.ts; policy compilation: rls.ts.
 */

import { Hono } from "hono";

import { createAuth, createDb } from "../auth";
import { resolveConfig } from "../lib/config";
import { buildRestContainer, type RestHonoEnv } from "./container";
import { deleteRows } from "./handlers/delete.handler";
import { insertRows } from "./handlers/insert.handler";
import { readRows } from "./handlers/query.handler";
import { callRpc } from "./handlers/rpc.handler";
import { updateRows } from "./handlers/update.handler";

export const rest = new Hono<RestHonoEnv>();

// Errors here must render the PostgREST envelope, not the GoTrue one — the
// app-level onError in src/index.ts switches on the /rest/v1 path prefix
// (Hono ignores a sub-app's own onError once mounted with .route()).

rest.use("*", async (c, next) => {
  // /rest/v1 is mounted outside the /auth/v1 config middleware, so resolve here.
  const db = createDb(c.env);
  const cfg = await resolveConfig(c.env, db);
  const auth = createAuth(cfg);
  const svc = buildRestContainer(c.env.DB, db, cfg, auth);
  c.set("cfg", cfg);
  c.set("auth", auth);
  c.set("svc", svc);
  c.set("restAuth", await svc.restAuth.resolve(c));
  await next();
});

rest.all("/rpc/:fn", callRpc);

rest.on(["GET", "HEAD"], "/:table", readRows);
rest.post("/:table", insertRows);
rest.patch("/:table", updateRows);
rest.delete("/:table", deleteRows);
