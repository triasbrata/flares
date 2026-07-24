import { Hono } from "hono";

import { createAuth, createDb } from "../auth";
import { resolveConfig } from "../lib/config";
import { buildContainer, type GotrueHonoEnv } from "./container";
import { identityAuthorize, identityUnlink } from "./handlers/identity.handler";
import { logout } from "./handlers/logout.handler";
import {
  challengeFactor,
  enrollFactor,
  removeFactor,
  verifyFactor,
} from "./handlers/mfa.handler";
import { oauthAuthorize, oauthCallback } from "./handlers/oauth.handler";
import { recover, requestOtp, resend } from "./handlers/otp.handler";
import { signUp } from "./handlers/signup.handler";
import { token } from "./handlers/token.handler";
import { getUser, reauthenticate, updateUser } from "./handlers/user.handler";
import { verifyGet, verifyPost } from "./handlers/verify.handler";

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

gotrue.post("/signup", signUp);

gotrue.post("/token", token);

gotrue.get("/user", getUser);
gotrue.put("/user", updateUser);
gotrue.get("/reauthenticate", reauthenticate);

gotrue.post("/otp", requestOtp);
gotrue.post("/recover", recover);
gotrue.post("/resend", resend);

gotrue.post("/verify", verifyPost);
gotrue.get("/verify", verifyGet);

gotrue.get("/authorize", oauthAuthorize);
gotrue.get("/callback", oauthCallback);

gotrue.post("/logout", logout);

gotrue.post("/factors", enrollFactor);
gotrue.post("/factors/:factorId/challenge", challengeFactor);
gotrue.post("/factors/:factorId/verify", verifyFactor);
gotrue.delete("/factors/:factorId", removeFactor);

gotrue.get("/user/identities/authorize", identityAuthorize);
gotrue.delete("/user/identities/:identityId", identityUnlink);
