import { createLocalJWKSet, jwtVerify, type JWTPayload } from "jose";

import type { Auth } from "../auth";
import { errors } from "../gotrue/errors";

export interface AccessTokenClaims extends JWTPayload {
  sub: string;
  role?: string;
  session_id?: string;
  is_anonymous?: boolean;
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
    const { payload } = await jwtVerify(token, keySet);
    if (!payload.sub) throw new Error("missing sub");
    return payload as AccessTokenClaims;
  } catch {
    // Signature, expiry and malformed-token failures all collapse into the
    // same GoTrue response so the endpoint leaks nothing about which failed.
    throw errors.unauthorized("bad_jwt", "invalid JWT: unable to parse or verify signature");
  }
}
