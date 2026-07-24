import type { Env } from "../../env";
import { errors } from "../../gotrue/errors";
import { safeEqual } from "../../lib/apikey";

export interface IAdminAuthService {
  requireServiceRole(presented: string | undefined): void;
}

/**
 * Service-role gate. Both the deployment env value and any DB override are
 * accepted, so rotating the key through the config table cannot lock the
 * operator out via a stale-or-typo'd value. The anon key is never sufficient.
 */
export class AdminAuthService implements IAdminAuthService {
  constructor(
    private readonly env: Env,
    private readonly cfg: Env,
  ) {}

  requireServiceRole(presented: string | undefined): void {
    const candidates = [this.env.SERVICE_ROLE_KEY, this.cfg.SERVICE_ROLE_KEY].filter(
      (k): k is string => Boolean(k),
    );
    if (candidates.length === 0) {
      throw errors.internal("Server is missing SERVICE_ROLE_KEY");
    }

    if (!presented) {
      throw errors.unauthorized("no_api_key", "No API key found in request");
    }

    const ok = candidates.some((key) => safeEqual(presented, key));
    if (!ok) {
      throw errors.forbidden("not_admin", "Service role key required");
    }
  }
}
