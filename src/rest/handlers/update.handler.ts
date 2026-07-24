import type { RestContext } from "../container";
import { restErrors } from "../errors";
import { parseQuery } from "../parser";
import { parsePrefer, pathParam, projectRows, respondRows, wantsSingle } from "./http";

/** PATCH /:table — update. */
export const updateRows = async (c: RestContext) => {
  const { data } = c.var.svc;
  const table = await data.requireTable(pathParam(c, "table"));
  const query = parseQuery(c.req.queries());
  const auth = c.get("restAuth");
  const prefer = parsePrefer(c);

  let sets: unknown;
  try {
    sets = await c.req.json();
  } catch {
    throw restErrors.invalidBody("could not parse JSON body");
  }
  if (typeof sets !== "object" || sets === null || Array.isArray(sets)) {
    throw restErrors.invalidBody("expected a JSON object");
  }

  const wantRepresentation = prefer.representation || wantsSingle(c);
  const result = await data.update(table, query, auth, sets as Record<string, unknown>, {
    returning: wantRepresentation,
  });

  if (!wantRepresentation) return c.body(null, 204);
  return respondRows(c, projectRows(table, query, result), 200);
};
