import type { Db } from "../../auth";
import type { Env } from "../../env";
import { errors } from "../../gotrue/errors";
import {
  CONFIG_KEYS,
  deleteConfig,
  isConfigKey,
  listConfig,
  setConfig,
  type ConfigKey,
} from "../../lib/config";

export interface IConfigService {
  list(): Promise<{ keys: readonly string[]; config: Awaited<ReturnType<typeof listConfig>> }>;
  set(key: string | undefined, value: unknown): Promise<ConfigKey>;
  remove(key: string): Promise<void>;
}

/**
 * Runtime-config overrides for the admin surface. Thin policy layer over the
 * shared store in `src/lib/config.ts` (which owns the `config` table,
 * encryption, and the per-request `resolveConfig` overlay).
 */
export class ConfigService implements IConfigService {
  constructor(
    private readonly cfg: Env,
    private readonly db: Db,
  ) {}

  private requireKey(key: string | undefined): ConfigKey {
    if (!key || !isConfigKey(key)) {
      throw errors.badRequest(
        "invalid_config_key",
        `Unknown or non-overridable key: ${key ?? ""}`,
      );
    }
    return key;
  }

  /** Lists overrides. Secret values are redacted by `listConfig`. */
  async list() {
    return { keys: CONFIG_KEYS, config: await listConfig(this.db) };
  }

  async set(key: string | undefined, value: unknown): Promise<ConfigKey> {
    const valid = this.requireKey(key);
    if (typeof value !== "string") {
      throw errors.badRequest("invalid_config_value", "value must be a string");
    }
    await setConfig(this.cfg, this.db, valid, value);
    return valid;
  }

  async remove(key: string): Promise<void> {
    await deleteConfig(this.db, this.requireKey(key));
  }
}
