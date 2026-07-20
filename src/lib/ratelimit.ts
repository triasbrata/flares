import { sql } from "drizzle-orm";

import type { Db } from "../auth";
import { errors } from "../gotrue/errors";

export interface RateLimitRule {
  /** Window length in seconds. */
  windowSeconds: number;
  /** Requests permitted per window. */
  max: number;
}

/**
 * Fixed-window counter.
 *
 * The whole check is a single upsert with RETURNING, so counting is atomic:
 * a read-then-write would let concurrent requests at the edge each observe
 * the same count and all pass.
 *
 * Fixed windows admit up to 2x the limit across a window boundary. That is an
 * accepted trade for one round trip; these limits exist to stop mail floods,
 * not to meter precisely.
 */
export async function consumeRateLimit(
  db: Db,
  key: string,
  rule: RateLimitRule,
): Promise<{ allowed: boolean; count: number }> {
  const now = Date.now();
  const windowMs = rule.windowSeconds * 1000;

  const rows = await db.all<{ count: number }>(sql`
    INSERT INTO rate_limit ("key", "count", "windowStart")
    VALUES (${key}, 1, ${now})
    ON CONFLICT("key") DO UPDATE SET
      "count" = CASE
        WHEN ${now} - rate_limit."windowStart" >= ${windowMs} THEN 1
        ELSE rate_limit."count" + 1
      END,
      "windowStart" = CASE
        WHEN ${now} - rate_limit."windowStart" >= ${windowMs} THEN ${now}
        ELSE rate_limit."windowStart"
      END
    RETURNING "count"
  `);

  const count = rows[0]?.count ?? 1;
  return { allowed: count <= rule.max, count };
}

/** Throws GoTrue's 429 when the limit is exceeded. */
export async function enforceRateLimit(
  db: Db,
  key: string,
  rule: RateLimitRule,
  message: string,
): Promise<void> {
  const { allowed } = await consumeRateLimit(db, key, rule);
  if (!allowed) {
    throw errors.tooManyRequests("over_email_send_rate_limit", message);
  }
}
