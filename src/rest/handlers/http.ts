import type { RestContext } from "../container";
import { restErrors } from "../errors";
import type { TableInfo } from "../introspect";
import type { ParsedQuery } from "../parser";

export interface Prefer {
  representation: boolean;
  countExact: boolean;
  resolution?: "merge-duplicates" | "ignore-duplicates";
}

export function parsePrefer(c: RestContext): Prefer {
  const raw = (c.req.header("prefer") ?? "").toLowerCase();
  const parts = raw.split(",").map((s) => s.trim());
  return {
    representation: parts.includes("return=representation"),
    countExact: parts.includes("count=exact"),
    resolution: parts.includes("resolution=merge-duplicates")
      ? "merge-duplicates"
      : parts.includes("resolution=ignore-duplicates")
        ? "ignore-duplicates"
        : undefined,
  };
}

export function wantsSingle(c: RestContext): boolean {
  return (c.req.header("accept") ?? "").includes("vnd.pgrst.object");
}

/** A path parameter the route pattern guarantees. */
export function pathParam(c: RestContext, name: string): string {
  return c.req.param(name) ?? "";
}

/**
 * Shapes a representation response: `.single()` unwraps exactly one row (406
 * PGRST116 otherwise), everything else returns the array.
 */
export function respondRows(
  c: RestContext,
  rows: Record<string, unknown>[],
  status: 200 | 201,
): Response {
  if (wantsSingle(c)) {
    if (rows.length !== 1) throw restErrors.singularity(rows.length);
    return c.json(rows[0], status);
  }
  return c.json(rows, status);
}

/** Vertical-filters write representations through the `select` param. */
export function projectRows(
  table: TableInfo,
  query: ParsedQuery,
  rows: Record<string, unknown>[],
): Record<string, unknown>[] {
  const items = query.select;
  if (items.some((i) => i.kind === "embed")) {
    throw restErrors.parse("embedded resources are not supported in mutation responses");
  }
  if (items.length === 1 && items[0]!.kind === "star") return rows;

  return rows.map((row) => {
    const out: Record<string, unknown> = {};
    for (const item of items) {
      if (item.kind === "star") {
        Object.assign(out, row);
      } else if (item.kind === "column") {
        out[item.alias] = row[item.name];
      }
    }
    return out;
  });
}
