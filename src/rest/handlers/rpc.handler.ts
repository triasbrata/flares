import type { RestContext } from "../container";
import { restErrors } from "../errors";
import { pathParam } from "./http";

/** /rpc/:fn — no SQL functions exist on D1; answer like PostgREST with none defined. */
export const callRpc = (c: RestContext): never => {
  throw restErrors.unknownFunction(pathParam(c, "fn"));
};
