import type { Context } from "hono";

import type { Db } from "../auth";
import type { Env } from "../env";
import { PolicyAdminRepository } from "./repositories/policy-admin.repository";
import { AdminAuthService, type IAdminAuthService } from "./services/admin-auth.service";
import { ConfigService, type IConfigService } from "./services/config.service";
import { PolicyService, type IPolicyService } from "./services/policy.service";

/**
 * Per-request dependency container for the admin surface (handler → service →
 * repository, see CLAUDE.md "Architecture rules").
 */
export interface AdminContainer {
  auth: IAdminAuthService;
  config: IConfigService;
  policies: IPolicyService;
}

export function buildAdminContainer(db: Db, env: Env, cfg: Env): AdminContainer {
  const policyRepo = new PolicyAdminRepository(db);

  return {
    auth: new AdminAuthService(env, cfg),
    // setConfig encrypts with BETTER_AUTH_SECRET, which is never overridable,
    // so the raw deployment env is the right source here.
    config: new ConfigService(env, db),
    policies: new PolicyService(policyRepo),
  };
}

export type AdminVars = { svc: AdminContainer };
export type AdminHonoEnv = { Bindings: Env; Variables: AdminVars };
export type AdminContext = Context<AdminHonoEnv>;
