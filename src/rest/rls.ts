/**
 * Emulated row-level security.
 *
 * SQLite has no RLS, so Postgres semantics are reproduced here: policies from
 * the `rest_policy` table are compiled into WHERE fragments (USING) and
 * per-row validations (WITH CHECK) on every query. Semantics mirror Postgres
 * permissive policies:
 *
 *   - no policy for the caller's role  → deny (select sees zero rows,
 *     writes affect zero rows, inserts are rejected with 42501)
 *   - several policies for one op      → OR'd together
 *   - `service_role`                   → bypasses RLS entirely
 *
 * Policy expressions are developer-authored SQL over the table's columns plus
 * `auth.uid()` / `auth.role()` / `auth.email()`, which are replaced with bound
 * parameters from the verified JWT — never string-interpolated.
 */

import { eq } from "drizzle-orm";

import type { Auth, Db } from "../auth";
import type { Env } from "../env";
import { restPolicy } from "../db/schema";
import { safeEqual } from "../lib/apikey";
import { verifyAccessToken, type AccessTokenClaims } from "../lib/jwt";
import { restErrors } from "./errors";

export interface RestAuthContext {
  /** anon | authenticated | service_role | any custom role stored on the user. */
  role: string;
  uid: string | null;
  email: string | null;
  claims: AccessTokenClaims | null;
}

/**
 * Resolves the caller to a role, PostgREST-style: a verified JWT wins,
 * otherwise the static key presented decides between anon and service_role.
 * supabase-js sends `apikey` on every call and puts the access token (or the
 * same static key) in `Authorization: Bearer`.
 */
export async function resolveRestAuth(
  c: { env: Env; req: { header(name: string): string | undefined } },
  auth: Auth,
): Promise<RestAuthContext> {
  const anonKey = c.env.ANON_KEY;
  const serviceKey = c.env.SERVICE_ROLE_KEY;
  if (!anonKey && !serviceKey) {
    throw new Error("Server is missing ANON_KEY and SERVICE_ROLE_KEY");
  }

  const apikey = c.req.header("apikey") ?? "";
  const authorization = c.req.header("authorization") ?? "";
  const bearer = authorization.toLowerCase().startsWith("bearer ")
    ? authorization.slice(7)
    : "";

  const presented = bearer || apikey;
  if (!presented) throw restErrors.noApiKey();

  // Static keys first: they are opaque strings, never JWTs.
  if (serviceKey && safeEqual(presented, serviceKey)) {
    return { role: "service_role", uid: null, email: null, claims: null };
  }
  if (anonKey && safeEqual(presented, anonKey)) {
    return { role: "anon", uid: null, email: null, claims: null };
  }

  if (presented.split(".").length === 3) {
    let claims: AccessTokenClaims;
    try {
      claims = await verifyAccessToken(auth, presented);
    } catch {
      throw restErrors.badJwt();
    }
    return {
      role: typeof claims.role === "string" && claims.role ? claims.role : "authenticated",
      uid: claims.sub,
      email: typeof claims.email === "string" ? claims.email : null,
      claims,
    };
  }

  throw restErrors.badJwt("Invalid API key");
}

export type PolicyOperation = "select" | "insert" | "update" | "delete";

export interface Policy {
  usingExpr: string | null;
  checkExpr: string | null;
}

/** Policies applying to this table+operation+role. `all` rows match every op. */
export async function policiesFor(
  db: Db,
  table: string,
  operation: PolicyOperation,
  role: string,
): Promise<Policy[]> {
  const rows = await db
    .select({
      operation: restPolicy.operation,
      roles: restPolicy.roles,
      usingExpr: restPolicy.usingExpr,
      checkExpr: restPolicy.checkExpr,
    })
    .from(restPolicy)
    .where(eq(restPolicy.tableName, table));

  return rows
    .filter((r) => r.operation === operation || r.operation === "all")
    .filter((r) => {
      const roles = r.roles.split(",").map((s) => s.trim());
      return roles.includes(role) || roles.includes("*") || roles.includes("public");
    })
    .map((r) => ({ usingExpr: r.usingExpr, checkExpr: r.checkExpr }));
}

export interface SqlFragment {
  sql: string;
  params: unknown[];
}

/** Converts a JS value into something D1 can bind. */
export function bindable(value: unknown): string | number | null {
  if (value === null || value === undefined) return null;
  if (typeof value === "boolean") return value ? 1 : 0;
  if (typeof value === "number" || typeof value === "string") return value;
  // Objects/arrays land as JSON text, matching how JSON columns are stored.
  return JSON.stringify(value);
}

const AUTH_FN = /auth\.(uid|role|email|jwt)\s*\(\s*\)/g;

/**
 * Compiles one policy expression: `auth.*()` calls become bound params; when
 * `overlay` is given, bare references to those columns become bound params
 * too (this is how WITH CHECK is evaluated against a candidate row — the new
 * row's values are substituted in, columns not in the overlay stay as column
 * references). Everything is replaced in one left-to-right pass so parameter
 * order matches placeholder order.
 */
export function compileExpr(
  expr: string,
  auth: RestAuthContext,
  overlay?: Map<string, unknown>,
): SqlFragment {
  const params: unknown[] = [];

  const authPattern = AUTH_FN.source;
  const overlayPattern = overlay?.size
    ? `|(?<![\\w."'])(${[...overlay.keys()].map((c) => c.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")).join("|")})(?![\\w"'])`
    : "";
  const combined = new RegExp(`${authPattern}${overlayPattern}`, "g");

  const sql = expr.replace(combined, (match, authFn: string | undefined, column: string | undefined) => {
    if (authFn === "jwt") {
      throw restErrors.parse("auth.jwt() is not supported in policies; use auth.uid()/auth.role()/auth.email()");
    }
    if (authFn === "uid") {
      params.push(auth.uid);
      return "?";
    }
    if (authFn === "role") {
      params.push(auth.role);
      return "?";
    }
    if (authFn === "email") {
      params.push(auth.email);
      return "?";
    }
    params.push(bindable(overlay!.get(column!)));
    return "?";
  });

  return { sql, params };
}

/**
 * USING fragment for select/update/delete. Returns:
 *   null                  → service_role (no restriction)
 *   { sql: "0=1" }        → deny (no applicable policy)
 *   { sql, params }       → OR of every applicable policy's USING
 */
export async function usingFragment(
  db: Db,
  table: string,
  operation: PolicyOperation,
  auth: RestAuthContext,
): Promise<SqlFragment | null> {
  if (auth.role === "service_role") return null;
  const policies = await policiesFor(db, table, operation, auth.role);
  const usable = policies.filter((p) => p.usingExpr);
  if (!usable.length) return { sql: "0=1", params: [] };

  const compiled = usable.map((p) => compileExpr(p.usingExpr!, auth));
  return {
    sql: compiled.map((f) => `(${f.sql})`).join(" OR "),
    params: compiled.flatMap((f) => f.params),
  };
}

/**
 * WITH CHECK fragment for one candidate row (insert, or update overlay).
 * Returns null when the caller is service_role. Throws 42501 when no policy
 * carries a usable check for this role — deny by default, like Postgres with
 * RLS enabled and no policy.
 *
 * For insert every column is overlaid (absent keys check as NULL, matching
 * the NULL the insert will write). For update only assigned columns overlay;
 * untouched columns stay column references evaluated against the stored row.
 */
export function checkFragment(
  table: string,
  policies: Policy[],
  auth: RestAuthContext,
  overlay: Map<string, unknown>,
): SqlFragment | null {
  if (auth.role === "service_role") return null;
  // Postgres: a policy without WITH CHECK falls back to its USING expression.
  const usable = policies
    .map((p) => p.checkExpr ?? p.usingExpr)
    .filter((expr): expr is string => Boolean(expr));
  if (!usable.length) throw restErrors.rlsViolation(table);

  const compiled = usable.map((expr) => compileExpr(expr, auth, overlay));
  return {
    sql: compiled.map((f) => `(${f.sql})`).join(" OR "),
    params: compiled.flatMap((f) => f.params),
  };
}

/** Convenience wrapper: fetch insert/update policies once for check use. */
export async function checkPolicies(
  db: Db,
  table: string,
  operation: PolicyOperation,
  auth: RestAuthContext,
): Promise<Policy[]> {
  if (auth.role === "service_role") return [];
  return policiesFor(db, table, operation, auth.role);
}
