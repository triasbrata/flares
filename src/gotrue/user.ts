import type { account as accountTable, user as userTable } from "../db/schema";
import { parseJson } from "../lib/json";
import { normalizePhone } from "../lib/sms";

type UserRow = typeof userTable.$inferSelect;
type AccountRow = typeof accountTable.$inferSelect;

/** GoTrue's identity JSON — one entry per linked sign-in method. */
export interface GotrueIdentity {
  identity_id: string;
  id: string;
  user_id: string;
  identity_data: Record<string, unknown>;
  provider: string;
  last_sign_in_at: string | null;
  created_at: string;
  updated_at: string;
}

/** GoTrue's user JSON, as consumed by `@supabase/auth-js`. */
export interface GotrueUser {
  id: string;
  aud: string;
  role: string;
  email: string;
  email_confirmed_at: string | null;
  phone: string;
  phone_confirmed_at: string | null;
  confirmed_at: string | null;
  last_sign_in_at: string | null;
  app_metadata: Record<string, unknown>;
  user_metadata: Record<string, unknown>;
  identities: GotrueIdentity[];
  created_at: string;
  updated_at: string;
  is_anonymous: boolean;
  is_sso_user: boolean;
}

export { parseJson };

/**
 * better-auth requires a unique, non-null email on every user, but a
 * phone-only account has none. A synthetic address under this reserved domain
 * stands in; `toGotrueUser` blanks it so it never reaches a client.
 */
export const PHONE_EMAIL_DOMAIN = "phone.flares.local";

const PHONE_EMAIL_SUFFIX = `@${PHONE_EMAIL_DOMAIN}`;

export function syntheticPhoneEmail(phone: string): string {
  return `${normalizePhone(phone).replace("+", "")}${PHONE_EMAIL_SUFFIX}`;
}

/** The user's real email — "" for anonymous and phone-only (synthetic) accounts. */
export function publicEmail(row: UserRow): string {
  if (row.isAnonymous) return "";
  const email = row.email ?? "";
  return email.endsWith(PHONE_EMAIL_SUFFIX) ? "" : email;
}

function iso(value: Date | null | undefined): string | null {
  return value ? new Date(value).toISOString() : null;
}

/**
 * better-auth records the credential provider as "credential"; GoTrue calls
 * that identity "email".
 */
function providerName(providerId: string): string {
  return providerId === "credential" ? "email" : providerId;
}

export function toGotrueIdentity(row: AccountRow, user: UserRow): GotrueIdentity {
  return {
    identity_id: row.id,
    id: row.accountId,
    user_id: row.userId,
    identity_data: {
      email: publicEmail(user),
      sub: row.accountId,
      ...parseJson(user.userMetadata),
    },
    provider: providerName(row.providerId),
    last_sign_in_at: iso(user.lastSignInAt),
    created_at: new Date(row.createdAt).toISOString(),
    updated_at: new Date(row.updatedAt).toISOString(),
  };
}

export function toGotrueUser(row: UserRow, accounts: AccountRow[] = []): GotrueUser {
  const emailConfirmedAt = iso(row.emailConfirmedAt);
  const phoneConfirmedAt = iso(row.phoneConfirmedAt);

  return {
    id: row.id,
    aud: row.aud,
    role: row.role,
    // GoTrue represents "no email" as an empty string, not null. Anonymous
    // and phone-only users still carry a synthetic address in the `user`
    // table, which must not leak into the response.
    email: publicEmail(row),
    email_confirmed_at: emailConfirmedAt,
    phone: row.phone ?? "",
    phone_confirmed_at: phoneConfirmedAt,
    // GoTrue sets `confirmed_at` to whichever identity was confirmed first.
    confirmed_at: emailConfirmedAt ?? phoneConfirmedAt,
    last_sign_in_at: iso(row.lastSignInAt),
    app_metadata: parseJson(row.appMetadata),
    user_metadata: parseJson(row.userMetadata),
    identities: accounts.map((a) => toGotrueIdentity(a, row)),
    created_at: new Date(row.createdAt).toISOString(),
    updated_at: new Date(row.updatedAt).toISOString(),
    is_anonymous: Boolean(row.isAnonymous),
    is_sso_user: Boolean(row.isSsoUser),
  };
}
