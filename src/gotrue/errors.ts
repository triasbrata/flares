import type { Context } from "hono";

/**
 * GoTrue error shapes. auth-js reads, in order:
 *   msg || message || error_description || error
 * and picks the error code from `code` (API version >= 2024-01-01) or the
 * legacy `error_code`. We emit all of them so either client path works.
 *
 * `/token` is the exception: it is an OAuth2 endpoint and GoTrue answers with
 * the bare OAuth error envelope, which some clients match on directly.
 */
export interface GotrueErrorBody {
  code: number;
  error_code: string;
  msg: string;
}

export interface OauthErrorBody {
  error: string;
  error_description: string;
}

export class GotrueError extends Error {
  readonly status: number;
  readonly errorCode: string;
  /** Emit the OAuth2 envelope instead of the GoTrue one (used by /token). */
  readonly oauth: boolean;

  constructor(status: number, errorCode: string, message: string, opts?: { oauth?: boolean }) {
    super(message);
    this.name = "GotrueError";
    this.status = status;
    this.errorCode = errorCode;
    this.oauth = opts?.oauth ?? false;
  }

  toBody(): GotrueErrorBody | OauthErrorBody {
    if (this.oauth) {
      return { error: this.errorCode, error_description: this.message };
    }
    return { code: this.status, error_code: this.errorCode, msg: this.message };
  }
}

export const errors = {
  badRequest: (code: string, msg: string) => new GotrueError(400, code, msg),
  unauthorized: (code: string, msg: string) => new GotrueError(401, code, msg),
  forbidden: (code: string, msg: string) => new GotrueError(403, code, msg),
  notFound: (code: string, msg: string) => new GotrueError(404, code, msg),
  conflict: (code: string, msg: string) => new GotrueError(409, code, msg),
  unprocessable: (code: string, msg: string) => new GotrueError(422, code, msg),
  tooManyRequests: (code: string, msg: string) => new GotrueError(429, code, msg),
  internal: (msg: string) => new GotrueError(500, "unexpected_failure", msg),

  /** OAuth2-envelope variants, for /token only. */
  invalidGrant: (msg: string) => new GotrueError(400, "invalid_grant", msg, { oauth: true }),
  // GoTrue really does emit "invalid request" with a space here (see its
  // IdTokenGrant handler); kept verbatim for wire compatibility.
  invalidRequest: (msg: string) => new GotrueError(400, "invalid request", msg, { oauth: true }),
  unsupportedGrantType: (msg: string) =>
    new GotrueError(400, "unsupported_grant_type", msg, { oauth: true }),
};

export function errorResponse(c: Context, err: unknown): Response {
  if (err instanceof GotrueError) {
    return c.json(err.toBody(), err.status as 400);
  }
  const wrapped = errors.internal(
    err instanceof Error ? err.message : "Unexpected failure, please retry",
  );
  return c.json(wrapped.toBody(), 500);
}
