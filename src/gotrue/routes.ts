import { Hono } from "hono";

import { createAuth, createDb } from "../auth";
import { resolveConfig } from "../lib/config";
import { buildContainer, type GotrueHonoEnv } from "./container";
import { IdentityHandler } from "./handlers/identity.handler";
import { LogoutHandler } from "./handlers/logout.handler";
import { MfaHandler } from "./handlers/mfa.handler";
import { OauthHandler } from "./handlers/oauth.handler";
import { OtpHandler } from "./handlers/otp.handler";
import { SignupHandler } from "./handlers/signup.handler";
import { TokenHandler } from "./handlers/token.handler";
import { UserHandler } from "./handlers/user.handler";
import { VerifyHandler } from "./handlers/verify.handler";

/**
 * The GoTrue router: route registration only. Request parsing lives in
 * `handlers/`, business logic in `services/`, D1 access in `repositories/`
 * (handler → service → repository — see CLAUDE.md "Architecture rules").
 */
export const gotrue = new Hono<GotrueHonoEnv>();

gotrue.use("*", async (c, next) => {
  const db = createDb(c.env);
  // Effective config: deployment env with `config` overrides applied. Handlers
  // read the container's cfg (never c.env) so a panel change takes effect
  // without a redeploy. The app-level middleware in src/index.ts resolves this
  // once for the whole /auth/v1 surface; reuse it, resolving only if mounted
  // alone.
  const cfg = c.get("cfg") ?? (await resolveConfig(c.env, db));
  const auth = c.get("auth") ?? createAuth(cfg);
  c.set("db", db);
  c.set("cfg", cfg);
  c.set("auth", auth);
  c.set("svc", buildContainer(db, cfg, auth));
  await next();
});

gotrue.post("/signup", (c) => new SignupHandler(c.var.svc).signUp(c));

gotrue.post("/token", (c) => new TokenHandler(c.var.svc).token(c));

gotrue.get("/user", (c) => new UserHandler(c.var.svc).get(c));
gotrue.put("/user", (c) => new UserHandler(c.var.svc).update(c));
gotrue.get("/reauthenticate", (c) => new UserHandler(c.var.svc).reauthenticate(c));

gotrue.post("/otp", (c) => new OtpHandler(c.var.svc).request(c));
gotrue.post("/recover", (c) => new OtpHandler(c.var.svc).recover(c));
gotrue.post("/resend", (c) => new OtpHandler(c.var.svc).resend(c));

gotrue.post("/verify", (c) => new VerifyHandler(c.var.svc).post(c));
gotrue.get("/verify", (c) => new VerifyHandler(c.var.svc).get(c));

gotrue.get("/authorize", (c) => new OauthHandler(c.var.svc).authorize(c));
gotrue.get("/callback", (c) => new OauthHandler(c.var.svc).callback(c));

gotrue.post("/logout", (c) => new LogoutHandler(c.var.svc).logout(c));

gotrue.post("/factors", (c) => new MfaHandler(c.var.svc).enroll(c));
gotrue.post("/factors/:factorId/challenge", (c) => new MfaHandler(c.var.svc).challenge(c));
gotrue.post("/factors/:factorId/verify", (c) => new MfaHandler(c.var.svc).verify(c));
gotrue.delete("/factors/:factorId", (c) => new MfaHandler(c.var.svc).remove(c));

gotrue.get("/user/identities/authorize", (c) => new IdentityHandler(c.var.svc).authorize(c));
gotrue.delete("/user/identities/:identityId", (c) => new IdentityHandler(c.var.svc).unlink(c));
