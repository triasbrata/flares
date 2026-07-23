import type { Context } from "hono";

import type { Auth, Db } from "../auth";
import type { Env } from "../env";
import { createMailer } from "../lib/mailer";
import { createSms } from "../lib/sms";
import { AccountRepository } from "./repositories/account.repository";
import { MfaRepository } from "./repositories/mfa.repository";
import { OauthFlowRepository } from "./repositories/oauth-flow.repository";
import { OneTimeTokenRepository } from "./repositories/one-time-token.repository";
import { RefreshTokenRepository } from "./repositories/refresh-token.repository";
import { SessionRepository } from "./repositories/session.repository";
import { UserRepository } from "./repositories/user.repository";
import { MfaService, type IMfaService } from "./services/mfa.service";
import { OauthService, type IOauthService } from "./services/oauth.service";
import { OtpService, type IOtpService } from "./services/otp.service";
import { RateLimitService, type IRateLimitService } from "./services/ratelimit.service";
import { SessionService, type ISessionService } from "./services/session.service";
import { UserService, type IUserService } from "./services/user.service";
import {
  VerificationService,
  type IVerificationService,
} from "./services/verification.service";

/**
 * Per-request dependency container for the GoTrue surface: repositories wrap
 * D1 access, services hold the business logic, handlers only parse HTTP and
 * call services. Built per request because D1 (and therefore everything
 * downstream of it) only exists inside fetch scope.
 */
export interface GotrueContainer {
  cfg: Env;
  auth: Auth;
  users: IUserService;
  sessions: ISessionService;
  otp: IOtpService;
  mfa: IMfaService;
  oauth: IOauthService;
  verification: IVerificationService;
  rateLimit: IRateLimitService;
}

export function buildContainer(db: Db, cfg: Env, auth: Auth): GotrueContainer {
  const userRepo = new UserRepository(db);
  const sessionRepo = new SessionRepository(db);
  const refreshTokenRepo = new RefreshTokenRepository(db);
  const oneTimeTokenRepo = new OneTimeTokenRepository(db);
  const mfaRepo = new MfaRepository(db);
  const oauthFlowRepo = new OauthFlowRepository(db);
  const accountRepo = new AccountRepository(db);

  // Delivery backends are thunks so a misconfigured backend only fails the
  // requests that actually send, not every request.
  const otp = new OtpService(
    cfg,
    oneTimeTokenRepo,
    () => createMailer(cfg),
    () => createSms(cfg),
  );
  const sessions = new SessionService(auth, cfg, sessionRepo, refreshTokenRepo, userRepo);
  const mfa = new MfaService(cfg, mfaRepo);
  const oauth = new OauthService(auth, cfg, oauthFlowRepo);
  const users = new UserService(auth, cfg, userRepo, accountRepo, mfa, otp, sessions);
  const verification = new VerificationService(otp, users, sessions, userRepo);
  const rateLimit = new RateLimitService(db);

  return { cfg, auth, users, sessions, otp, mfa, oauth, verification, rateLimit };
}

export type GotrueVars = { auth: Auth; db: Db; cfg: Env; svc: GotrueContainer };
export type GotrueHonoEnv = { Bindings: Env; Variables: GotrueVars };
export type GotrueContext = Context<GotrueHonoEnv>;
