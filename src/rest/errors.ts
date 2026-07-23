import type { Context } from "hono";

/**
 * PostgREST error envelope. postgrest-js reads `message`, `code`, `details`,
 * `hint` from every non-2xx JSON body, so the shape here must stay exactly
 * this — it is not the GoTrue envelope from src/gotrue/errors.ts.
 *
 * Codes mirror what real PostgREST emits: PGRSTxxx for its own errors, and
 * bare Postgres SQLSTATE codes (42501, 42703, …) for errors Postgres itself
 * would have raised.
 */
export interface RestErrorBody {
  code: string;
  details: string | null;
  hint: string | null;
  message: string;
}

export class RestError extends Error {
  readonly status: number;
  readonly code: string;
  readonly details: string | null;
  readonly hint: string | null;

  constructor(
    status: number,
    code: string,
    message: string,
    opts?: { details?: string; hint?: string },
  ) {
    super(message);
    this.name = "RestError";
    this.status = status;
    this.code = code;
    this.details = opts?.details ?? null;
    this.hint = opts?.hint ?? null;
  }

  toBody(): RestErrorBody {
    return { code: this.code, details: this.details, hint: this.hint, message: this.message };
  }
}

export const restErrors = {
  /** Query-string / select grammar failures. */
  parse: (msg: string, details?: string) =>
    new RestError(400, "PGRST100", msg, details ? { details } : undefined),
  /** Request body isn't valid for the operation. */
  invalidBody: (msg: string) => new RestError(400, "PGRST102", msg),
  /** No apikey / bearer at all. Same message Kong emits in front of Supabase. */
  noApiKey: () => new RestError(401, "PGRST301", "No API key found in request"),
  /** Bad static key or unverifiable JWT. */
  badJwt: (msg = "JWT verification failed") => new RestError(401, "PGRST301", msg),
  /** Function endpoint (rpc) — no SQL functions exist on D1. */
  unknownFunction: (fn: string) =>
    new RestError(404, "PGRST202", `Could not find the function public.${fn} in the schema cache`),
  unknownTable: (table: string) =>
    new RestError(
      404,
      "PGRST205",
      `Could not find the table 'public.${table}' in the schema cache`,
    ),
  unknownRelationship: (table: string, rel: string) =>
    new RestError(
      400,
      "PGRST200",
      `Could not find a relationship between '${table}' and '${rel}' in the schema cache`,
    ),
  unknownColumn: (table: string, column: string) =>
    new RestError(400, "42703", `column ${table}.${column} does not exist`),
  rlsViolation: (table: string) =>
    new RestError(
      403,
      "42501",
      `new row violates row-level security policy for table "${table}"`,
    ),
  /** `.single()` — Accept: application/vnd.pgrst.object+json with rows != 1. */
  singularity: (rows: number) =>
    new RestError(406, "PGRST116", "JSON object requested, multiple (or no) rows returned", {
      details: rows === 0 ? "The result contains 0 rows" : `The result contains ${rows} rows`,
    }),
};

export function restErrorResponse(c: Context, err: unknown): Response {
  if (err instanceof RestError) {
    return c.json(err.toBody(), err.status as 400);
  }
  // A non-RestError reaching here is an unexpected fault (a raw D1/SQLite
  // error, most often). Its message can disclose schema or internals, so it is
  // logged server-side and the client gets a generic body. XX000 = Postgres
  // "internal_error", what PostgREST forwards on a crash.
  console.error("rest: unhandled error", err);
  return c.json(
    { code: "XX000", details: null, hint: null, message: "Internal server error" },
    500,
  );
}
