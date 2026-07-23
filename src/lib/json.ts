/**
 * Parses a JSON object column, returning `{}` for null, invalid, or
 * non-object values. Single source of truth — used by the JWT claim builder
 * (src/auth.ts) and the GoTrue user mappers (src/gotrue/user.ts).
 */
export function parseJson(value: unknown): Record<string, unknown> {
  if (typeof value !== "string" || value.length === 0) return {};
  try {
    const parsed = JSON.parse(value);
    return parsed && typeof parsed === "object" ? (parsed as Record<string, unknown>) : {};
  } catch {
    return {};
  }
}
