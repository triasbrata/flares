import type { Context } from "hono";

import type { Db } from "../auth";
import type { Env } from "../env";
import { PolicyAdminRepository } from "./repositories/policy-admin.repository";
import { SchemaRepository } from "./repositories/schema.repository";
import { AdminAuthService, type IAdminAuthService } from "./services/admin-auth.service";
import { ConfigService, type IConfigService } from "./services/config.service";
import { PolicyService, type IPolicyService } from "./services/policy.service";
import { SchemaService, type ISchemaService } from "./services/schema.service";

/**
 * Per-request dependency container for the admin surface (handler → service →
 * repository, see CLAUDE.md "Architecture rules").
 */
export interface AdminContainer {
  auth: IAdminAuthService;
  config: IConfigService;
  policies: IPolicyService;
  schema: ISchemaService;
}

export function buildAdminContainer(db: Db, env: Env, cfg: Env): AdminContainer {
  const policyRepo = new PolicyAdminRepository(db);
  // Schema introspection reads the raw D1 binding (sqlite_master + PRAGMAs),
  // like the REST surface's TableRepository — userland tables are not in the
  // drizzle schema.
  const schemaRepo = new SchemaRepository(env.DB);

  return {
    auth: new AdminAuthService(env, cfg),
    // setConfig encrypts with BETTER_AUTH_SECRET, which is never overridable,
    // so the raw deployment env is the right source here.
    config: new ConfigService(env, db),
    policies: new PolicyService(policyRepo),
    schema: new SchemaService(schemaRepo),
  };
}

export type AdminVars = { svc: AdminContainer };
export type AdminHonoEnv = { Bindings: Env; Variables: AdminVars };
export type AdminContext = Context<AdminHonoEnv>;
