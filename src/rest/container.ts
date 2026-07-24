import type { Context } from "hono";

import type { Auth, Db } from "../auth";
import type { Env } from "../env";
import { PolicyRepository } from "./repositories/policy.repository";
import { TableRepository } from "./repositories/table.repository";
import type { RestAuthContext } from "./rls";
import { RestDataService, type IRestDataService } from "./services/data.service";
import { RestAuthService, type IRestAuthService } from "./services/rest-auth.service";
import { RlsService } from "./services/rls.service";

/**
 * Per-request dependency container for the REST surface (handler → service →
 * repository, see CLAUDE.md "Architecture rules"). Built per request because
 * D1 only exists in fetch scope.
 */
export interface RestContainer {
  cfg: Env;
  restAuth: IRestAuthService;
  data: IRestDataService;
}

export function buildRestContainer(rawDb: D1Database, db: Db, cfg: Env, auth: Auth): RestContainer {
  const tableRepo = new TableRepository(rawDb);
  const policyRepo = new PolicyRepository(db);

  const rls = new RlsService(policyRepo, tableRepo);
  const data = new RestDataService(cfg, tableRepo, rls);
  const restAuth = new RestAuthService(auth, cfg);

  return { cfg, restAuth, data };
}

export type RestVars = { auth: Auth; cfg: Env; restAuth: RestAuthContext; svc: RestContainer };
export type RestHonoEnv = { Bindings: Env; Variables: RestVars };
export type RestContext = Context<RestHonoEnv>;
