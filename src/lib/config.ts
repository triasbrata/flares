/**
 * Runtime configuration overrides.
 *
 * Every tunable in `Env` can be overridden at request time from the `config`
 * table, so an operator changes behaviour (disable signups, rotate a provider
 * secret, add a redirect URL) from an admin panel without redeploying. The one
 * exception is `BETTER_AUTH_SECRET`: it is the master key that encrypts the
 * secret-classed overrides here, so it must stay env-only — otherwise a D1 leak
 * would yield the key that decrypts everything else.
 *
 * Secret-classed keys (`SECRET_KEYS`) are stored as AES-GCM ciphertext keyed on
 * `BETTER_AUTH_SECRET`; everything else is stored in plaintext. `resolveConfig`
 * overlays the decrypted values onto the deployment env once per request.
 */

import { eq } from "drizzle-orm";

import type { Env } from "../env";
import { config as configTable } from "../db/schema";
import type { Db } from "../auth";

/**
 * Env vars that may be overridden from the `config` table. This is every
 * string-typed key on `Env` except `BETTER_AUTH_SECRET` (see the file header).
 * A row whose key is not listed here is ignored by `resolveConfig`.
 */
export const CONFIG_KEYS = [
  "GOTRUE_URL",
  "JWT_ISS",
  "JWT_AUD",
  "JWT_EXP",
  "ALLOWED_ORIGINS",
  "ANON_KEY",
  "SERVICE_ROLE_KEY",
  "REST_MAX_ROWS",
  "MAILER_AUTOCONFIRM",
  "DISABLE_SIGNUP",
  "ENABLE_ANONYMOUS",
  "MAILER_BACKEND",
  "MAILER_FROM",
  "MAILER_FROM_NAME",
  "SITE_URL",
  "ADDITIONAL_REDIRECT_URLS",
  "OTP_EXPIRY_MINUTES",
  "SECURITY_UPDATE_PASSWORD_REQUIRE_REAUTHENTICATION",
  "ENABLE_PHONE",
  "SMS_BACKEND",
  "SMS_ACCOUNT_SID",
  "SMS_AUTH_TOKEN",
  "SMS_FROM",
  "GOOGLE_CLIENT_ID",
  "GOOGLE_CLIENT_SECRET",
  "GITHUB_CLIENT_ID",
  "GITHUB_CLIENT_SECRET",
  "APPLE_CLIENT_ID",
  "APPLE_CLIENT_SECRET",
] as const;

export type ConfigKey = (typeof CONFIG_KEYS)[number];

const CONFIG_KEY_SET = new Set<string>(CONFIG_KEYS);

/** Keys stored encrypted at rest — credentials and static API keys. */
export const SECRET_KEYS = new Set<ConfigKey>([
  "ANON_KEY",
  "SERVICE_ROLE_KEY",
  "GOOGLE_CLIENT_SECRET",
  "GITHUB_CLIENT_SECRET",
  "APPLE_CLIENT_SECRET",
  "SMS_ACCOUNT_SID",
  "SMS_AUTH_TOKEN",
]);

export function isConfigKey(key: string): key is ConfigKey {
  return CONFIG_KEY_SET.has(key);
}

export function isSecretKey(key: ConfigKey): boolean {
  return SECRET_KEYS.has(key);
}

// ---------------------------------------------------------------------------
// AES-GCM at rest
// ---------------------------------------------------------------------------

const encoder = new TextEncoder();
const decoder = new TextDecoder();

/** Derives a stable AES-256 key from BETTER_AUTH_SECRET. */
async function aesKey(secret: string): Promise<CryptoKey> {
  const digest = await crypto.subtle.digest("SHA-256", encoder.encode(secret));
  return crypto.subtle.importKey("raw", digest, { name: "AES-GCM" }, false, [
    "encrypt",
    "decrypt",
  ]);
}

function toBase64(bytes: Uint8Array): string {
  return btoa(String.fromCharCode(...bytes));
}

function fromBase64(value: string): Uint8Array {
  return Uint8Array.from(atob(value), (ch) => ch.charCodeAt(0));
}

/** Encrypts a value: `base64(iv) . base64(ciphertext)`. */
export async function encryptValue(secret: string, plaintext: string): Promise<string> {
  const key = await aesKey(secret);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ciphertext = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv },
    key,
    encoder.encode(plaintext),
  );
  return `${toBase64(iv)}.${toBase64(new Uint8Array(ciphertext))}`;
}

export async function decryptValue(secret: string, stored: string): Promise<string> {
  const [ivPart, dataPart] = stored.split(".");
  if (!ivPart || !dataPart) throw new Error("malformed ciphertext");
  const key = await aesKey(secret);
  const plaintext = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv: fromBase64(ivPart) },
    key,
    fromBase64(dataPart),
  );
  return decoder.decode(plaintext);
}

// ---------------------------------------------------------------------------
// read / write
// ---------------------------------------------------------------------------

export interface ConfigRow {
  key: ConfigKey;
  value: string;
  encrypted: boolean;
  updatedAt: Date;
}

/**
 * Loads every override, decrypting secret-classed rows. A row that fails to
 * decrypt (e.g. BETTER_AUTH_SECRET was rotated) is skipped rather than allowed
 * to take down every request; the env value stands in.
 */
async function loadOverrides(env: Env, db: Db): Promise<Map<ConfigKey, string>> {
  const rows = await db.select().from(configTable);
  const out = new Map<ConfigKey, string>();
  for (const row of rows) {
    if (!isConfigKey(row.key)) continue;
    if (row.encrypted) {
      try {
        out.set(row.key, await decryptValue(env.BETTER_AUTH_SECRET, row.value));
      } catch {
        console.error(`config: failed to decrypt "${row.key}", falling back to env`);
      }
    } else {
      out.set(row.key, row.value);
    }
  }
  return out;
}

/**
 * Returns the effective env: the deployment env with `config` overrides applied
 * on top. Called once per request; the result is what handlers and `createAuth`
 * should read instead of the raw binding.
 */
export async function resolveConfig(env: Env, db: Db): Promise<Env> {
  const overrides = await loadOverrides(env, db);
  if (overrides.size === 0) return env;
  const merged: Record<string, unknown> = { ...env };
  for (const [key, value] of overrides) {
    // An empty override clears the key rather than forcing an empty string.
    merged[key] = value === "" ? undefined : value;
  }
  return merged as unknown as Env;
}

/** Upserts one override, encrypting it when the key is secret-classed. */
export async function setConfig(env: Env, db: Db, key: ConfigKey, value: string): Promise<void> {
  const encrypted = isSecretKey(key);
  const stored = encrypted ? await encryptValue(env.BETTER_AUTH_SECRET, value) : value;
  await db
    .insert(configTable)
    .values({ key, value: stored, encrypted, updatedAt: new Date() })
    .onConflictDoUpdate({
      target: configTable.key,
      set: { value: stored, encrypted, updatedAt: new Date() },
    });
}

export async function deleteConfig(db: Db, key: ConfigKey): Promise<void> {
  await db.delete(configTable).where(eq(configTable.key, key));
}

/**
 * Lists overrides for the admin panel. Secret-classed values are never
 * returned — only whether the key is set — so the endpoint cannot read back a
 * credential it accepted.
 */
export async function listConfig(db: Db): Promise<
  { key: string; value: string | null; secret: boolean; updatedAt: string }[]
> {
  const rows = await db.select().from(configTable);
  return rows
    .filter((row) => isConfigKey(row.key))
    .map((row) => {
      const secret = isSecretKey(row.key as ConfigKey);
      return {
        key: row.key,
        value: secret ? null : row.value,
        secret,
        updatedAt: new Date(row.updatedAt).toISOString(),
      };
    });
}
