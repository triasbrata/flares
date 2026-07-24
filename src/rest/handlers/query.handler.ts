import type { RestContext } from "../container";
import { parseQuery } from "../parser";
import { parsePrefer, pathParam, respondRows } from "./http";

/** GET / HEAD /:table — read with RLS, embeds, pagination, count. */
export const readRows = async (c: RestContext) => {
  const { data } = c.var.svc;
  const table = await data.requireTable(pathParam(c, "table"));
  const query = parseQuery(c.req.queries());
  const auth = c.get("restAuth");

  const { rows, total, offset } = await data.select(table, query, auth, {
    countExact: parsePrefer(c).countExact,
  });

  const rangeEnd = rows.length ? offset + rows.length - 1 : null;
  c.header(
    "content-range",
    `${rangeEnd === null ? "*" : `${offset}-${rangeEnd}`}/${total ?? "*"}`,
  );

  if (c.req.method === "HEAD") return c.body(null, 200);
  return respondRows(c, rows, 200);
};
