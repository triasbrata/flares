import type { Auth } from "../../auth";
import type { Env } from "../../env";
import { safeEqual } from "../../lib/apikey";
import { verifyAccessToken, type AccessTokenClaims } from "../../lib/jwt";
import { restErrors } from "../errors";
import type { RestAuthContext } from "../rls";

/** The only request surface this service needs — keeps Hono out of services. */
export interface HeaderSource {
  req: { header(name: string): string | undefined };
}

export interface IRestAuthService {
  resolve(c: HeaderSource): Promise<RestAuthContext>;
}

/**
 * Resolves the caller to a role, PostgREST-style: a verified JWT wins,
 * otherwise the static key presented decides between anon and service_role.
 * supabase-js sends `apikey` on every call and puts the access token (or the
 * same static key) in `Authorization: Bearer`.
 */
export class RestAuthService implements IRestAuthService {
  constructor(
    private readonly auth: Auth,
    private readonly cfg: Env,
  ) {}

  async resolve(c: HeaderSource): Promise<RestAuthContext> {
    const anonKey = this.cfg.ANON_KEY;
    const serviceKey = this.cfg.SERVICE_ROLE_KEY;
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
        claims = await verifyAccessToken(this.auth, presented);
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
}
