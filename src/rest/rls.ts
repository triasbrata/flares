/**
 * Emulated row-level security — the pure compilation half.
 *
 * SQLite has no RLS, so Postgres semantics are reproduced: policies from the
 * `rest_policy` table are compiled into WHERE fragments (USING) and per-row
 * validations (WITH CHECK) on every query. Semantics mirror Postgres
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
 *
 * Policy loading and enforcement (the DB-touching half) live in
 * `services/rls.service.ts`; caller resolution in
 * `services/rest-auth.service.ts`.
 */

import type { AccessTokenClaims } from "../lib/jwt";
import { restErrors } from "./errors";

export interface RestAuthContext {
  /** anon | authenticated | service_role | any custom role stored on the user. */
  role: string;
  uid: string | null;
  email: string | null;
  claims: AccessTokenClaims | null;
}

export type PolicyOperation = "select" | "insert" | "update" | "delete";

export interface Policy {
  usingExpr: string | null;
  checkExpr: string | null;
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
