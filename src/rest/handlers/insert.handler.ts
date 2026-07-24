import type { RestContext } from "../container";
import { restErrors } from "../errors";
import { parseQuery } from "../parser";
import { parsePrefer, pathParam, projectRows, respondRows, wantsSingle } from "./http";

/** POST /:table — insert / upsert. */
export const insertRows = async (c: RestContext) => {
  const { data } = c.var.svc;
  const table = await data.requireTable(pathParam(c, "table"));
  const query = parseQuery(c.req.queries());
  const auth = c.get("restAuth");
  const prefer = parsePrefer(c);

  let body: unknown;
  try {
    body = await c.req.json();
  } catch {
    throw restErrors.invalidBody("could not parse JSON body");
  }
  const rows = (Array.isArray(body) ? body : [body]) as Record<string, unknown>[];
  if (rows.some((r) => typeof r !== "object" || r === null || Array.isArray(r))) {
    throw restErrors.invalidBody("expected a JSON object or an array of objects");
  }

  const wantRepresentation = prefer.representation || wantsSingle(c);
  const result = await data.insert(table, query, auth, rows, {
    returning: wantRepresentation,
    resolution: prefer.resolution,
  });

  if (!wantRepresentation) return c.body(null, 201);
  return respondRows(c, projectRows(table, query, result), 201);
};
