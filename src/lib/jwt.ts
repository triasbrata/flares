import { createLocalJWKSet, jwtVerify, type JWTPayload } from "jose";

import type { Auth } from "../auth";
import { errors } from "../gotrue/errors";

export interface AccessTokenClaims extends JWTPayload {
  sub: string;
  role?: string;
  session_id?: string;
  is_anonymous?: boolean;
  /** Authenticator assurance level of the session: "aal1" or "aal2". */
  aal?: string;
}

/** Resolves the caller from the `Authorization: Bearer <access token>` header. */
export async function requireClaims(
  auth: Auth,
  header: string | undefined,
): Promise<AccessTokenClaims> {
  const token = bearerFrom(header);
  if (!token) {
    throw errors.unauthorized("no_authorization", "This endpoint requires a Bearer token");
  }
  return verifyAccessToken(auth, token);
}

export function bearerFrom(header: string | undefined | null): string | null {
  if (!header) return null;
  const [scheme, token] = header.split(" ");
  if (!scheme || !token) return null;
  if (scheme.toLowerCase() !== "bearer") return null;
  return token;
}

/**
 * Verifies an access token against the local JWKS.
 *
 * Keys are read from D1 through the jwt plugin rather than fetched over HTTP,
 * so this stays a single database read with no outbound request.
 */
export async function verifyAccessToken(auth: Auth, token: string): Promise<AccessTokenClaims> {
  const jwks = await auth.api.getJwks();
  if (!jwks?.keys?.length) {
    throw errors.internal("No signing keys available");
  }

  try {
    const keySet = createLocalJWKSet(jwks as Parameters<typeof createLocalJWKSet>[0]);
    // Pin the signing algorithm. Tokens are minted ES256 (see the jwt plugin in
    // src/auth.ts); accepting any other algorithm would open an alg-confusion
    // path where a caller picks how their token is verified.
    const { payload } = await jwtVerify(token, keySet, { algorithms: ["ES256"] });
    if (!payload.sub) throw new Error("missing sub");
    return payload as AccessTokenClaims;
  } catch {
    // Signature, expiry and malformed-token failures all collapse into the
    // same GoTrue response so the endpoint leaks nothing about which failed.
    throw errors.unauthorized("bad_jwt", "invalid JWT: unable to parse or verify signature");
  }
}
