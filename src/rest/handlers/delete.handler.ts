import type { RestContext } from "../container";
import { parseQuery } from "../parser";
import { parsePrefer, pathParam, projectRows, respondRows, wantsSingle } from "./http";

/** DELETE /:table. */
export const deleteRows = async (c: RestContext) => {
  const { data } = c.var.svc;
  const table = await data.requireTable(pathParam(c, "table"));
  const query = parseQuery(c.req.queries());
  const auth = c.get("restAuth");
  const prefer = parsePrefer(c);

  const wantRepresentation = prefer.representation || wantsSingle(c);
  const result = await data.remove(table, query, auth, { returning: wantRepresentation });

  if (!wantRepresentation) return c.body(null, 204);
  return respondRows(c, projectRows(table, query, result), 200);
};
