/**
 * /rest/v1 (PostgREST surface): CRUD through supabase-js `.from()`, RLS
 * enforcement per role, filters, ordering, pagination, count, single-object
 * responses, one-level embeds, upsert, and error shapes.
 *
 * Fixture tables + policies are provisioned by fixtures.sql via wrangler —
 * the developer-migration path, not a server internal.
 */
import { execSync } from "node:child_process";
import { test } from "node:test";
import { client, serviceClient, check } from "../helpers.ts";

function applyFixtures(): void {
  // The coverage harness serves an instrumented worker from its own wrangler
  // config and isolated D1 state; it exports both so the fixtures land in the
  // database the server under test actually reads.
  const config = process.env.FLARES_WRANGLER_CONFIG;
  const persist = process.env.FLARES_D1_PERSIST;
  const extra = [config && `-c ${config}`, persist && `--persist-to ${persist}`]
    .filter(Boolean)
    .join(" ");
  execSync(
    `pnpm exec wrangler d1 execute flares-auth --local --file=test/e2e/rest/fixtures.sql ${extra}`,
    { stdio: "pipe" },
  );
}

async function signUpUser() {
  const supabase = client();
  const email = `rest-${crypto.randomUUID()}@example.com`;
  const { data, error } = await supabase.auth.signUp({ email, password: "correct-horse-battery" });
  if (error || !data.session) throw new Error(`signUp failed: ${error?.message}`);
  return {
    id: data.user!.id,
    client: client({ Authorization: `Bearer ${data.session.access_token}` }),
  };
}

test("rest", async (t) => {
  applyFixtures();

  const svc = serviceClient();
  const userA = await signUpUser();
  const userB = await signUpUser();

  // --- service_role bypasses RLS -----------------------------------------
  const seedProjects = await svc
    .from("e2e_projects")
    .insert([{ name: "alpha" }, { name: "beta" }])
    .select();
  await check(t, "service_role insert returns rows", seedProjects.data?.length === 2,
    seedProjects.error?.message);
  const alpha = seedProjects.data![0] as { id: number };

  const seed = await svc.from("e2e_todos").insert([
    { user_id: userA.id, project_id: alpha.id, title: "a-one", done: false, priority: 3 },
    { user_id: userA.id, project_id: alpha.id, title: "a-two", done: true, priority: 1 },
    { user_id: userB.id, project_id: alpha.id, title: "b-one", done: false, priority: 2 },
  ]).select();
  await check(t, "service_role seeds todos", seed.data?.length === 3, seed.error?.message);

  const svcAll = await svc.from("e2e_todos").select();
  await check(t, "service_role sees every row", svcAll.data?.length === 3, svcAll.error?.message);

  // --- RLS: select --------------------------------------------------------
  const anonRows = await client().from("e2e_todos").select();
  await check(t, "anon has no policy: empty result, no error",
    !anonRows.error && anonRows.data?.length === 0, JSON.stringify(anonRows));

  const aRows = await userA.client.from("e2e_todos").select();
  await check(t, "user A sees only own rows", aRows.data?.length === 2, JSON.stringify(aRows.data));
  await check(t, "user A rows all belong to A",
    aRows.data?.every((r: any) => r.user_id === userA.id));

  const bRows = await userB.client.from("e2e_todos").select();
  await check(t, "user B sees only own row", bRows.data?.length === 1, JSON.stringify(bRows.data));

  // --- RLS: insert --------------------------------------------------------
  const ownInsert = await userA.client
    .from("e2e_todos")
    .insert({ user_id: userA.id, title: "a-three", priority: 2 })
    .select()
    .single();
  await check(t, "user A inserts own row", (ownInsert.data as any)?.title === "a-three",
    ownInsert.error?.message);

  const spoofInsert = await userA.client
    .from("e2e_todos")
    .insert({ user_id: userB.id, title: "spoofed" });
  await check(t, "insert for another user is rejected 42501",
    spoofInsert.error?.code === "42501", JSON.stringify(spoofInsert));

  const anonInsert = await client().from("e2e_todos").insert({ user_id: "x", title: "nope" });
  await check(t, "anon insert rejected 42501", anonInsert.error?.code === "42501",
    JSON.stringify(anonInsert));

  // --- filters / order / pagination --------------------------------------
  const eq = await userA.client.from("e2e_todos").select("title").eq("title", "a-one");
  await check(t, "eq filter", eq.data?.length === 1 && (eq.data[0] as any).title === "a-one",
    JSON.stringify(eq.data));

  const gt = await userA.client.from("e2e_todos").select("title,priority").gt("priority", 1);
  await check(t, "gt filter", gt.data?.length === 2, JSON.stringify(gt.data));

  const inFilter = await userA.client.from("e2e_todos").select("title").in("title", ["a-one", "a-two"]);
  await check(t, "in filter", inFilter.data?.length === 2, JSON.stringify(inFilter.data));

  const like = await userA.client.from("e2e_todos").select("title").like("title", "a-%");
  await check(t, "like filter", like.data?.length === 3, JSON.stringify(like.data));

  const isDone = await userA.client.from("e2e_todos").select("title").is("done", true);
  await check(t, "is true filter", isDone.data?.length === 1 && (isDone.data[0] as any).title === "a-two",
    JSON.stringify(isDone.data));

  const or = await userA.client.from("e2e_todos").select("title")
    .or("priority.eq.3,title.eq.a-two");
  await check(t, "or filter", or.data?.length === 2, JSON.stringify(or.data));

  const ordered = await userA.client.from("e2e_todos").select("title,priority")
    .order("priority", { ascending: false }).limit(2);
  await check(t, "order desc + limit",
    ordered.data?.length === 2 && (ordered.data[0] as any).priority === 3,
    JSON.stringify(ordered.data));

  const ranged = await userA.client.from("e2e_todos").select("title")
    .order("title").range(1, 2);
  await check(t, "range paginates", ranged.data?.length === 2 && (ranged.data[0] as any).title === "a-three",
    JSON.stringify(ranged.data));

  // --- count / head -------------------------------------------------------
  const counted = await userA.client.from("e2e_todos").select("*", { count: "exact", head: true });
  await check(t, "head+count=exact returns RLS-scoped count", counted.count === 3,
    String(counted.count));

  // --- single / maybeSingle ----------------------------------------------
  const single = await userA.client.from("e2e_todos").select().eq("title", "a-one").single();
  await check(t, "single returns object", (single.data as any)?.title === "a-one",
    single.error?.message);

  const tooMany = await userA.client.from("e2e_todos").select().single();
  await check(t, "single with many rows errors PGRST116", tooMany.error?.code === "PGRST116",
    JSON.stringify(tooMany));

  const maybeNone = await userA.client.from("e2e_todos").select().eq("title", "ghost").maybeSingle();
  await check(t, "maybeSingle with zero rows returns null data",
    !maybeNone.error && maybeNone.data === null, JSON.stringify(maybeNone));

  // --- embeds -------------------------------------------------------------
  const toOne = await userA.client.from("e2e_todos")
    .select("title, project:e2e_projects(name)").eq("title", "a-one").single();
  await check(t, "to-one embed returns object",
    (toOne.data as any)?.project?.name === "alpha", JSON.stringify(toOne.data));

  const toMany = await userA.client.from("e2e_projects")
    .select("name, e2e_todos(title)").eq("id", alpha.id).single();
  const embedded = (toMany.data as any)?.e2e_todos as { title: string }[] | undefined;
  await check(t, "to-many embed returns array", Array.isArray(embedded), JSON.stringify(toMany));
  // Three project rows exist under alpha (a-one, a-two, b-one) but the
  // embedded table's RLS must hide user B's row from user A.
  await check(t, "embedded rows respect the embedded table's RLS",
    embedded?.length === 2 && embedded.every((r) => r.title.startsWith("a-")),
    JSON.stringify(embedded));

  // --- update -------------------------------------------------------------
  const upd = await userA.client.from("e2e_todos")
    .update({ done: true }).eq("title", "a-one").select();
  await check(t, "update own row", upd.data?.length === 1 && (upd.data[0] as any).done === 1,
    JSON.stringify(upd));

  const updOther = await userB.client.from("e2e_todos")
    .update({ title: "hijack" }).eq("title", "a-two").select();
  await check(t, "update of another user's row affects nothing",
    !updOther.error && updOther.data?.length === 0, JSON.stringify(updOther));

  const updSpoof = await userA.client.from("e2e_todos")
    .update({ user_id: userB.id }).eq("title", "a-one");
  await check(t, "update violating WITH CHECK is rejected 42501",
    updSpoof.error?.code === "42501", JSON.stringify(updSpoof));

  // --- upsert -------------------------------------------------------------
  const insertedId = (ownInsert.data as any)?.id as number;
  const upsert = await userA.client.from("e2e_todos")
    .upsert({ id: insertedId, user_id: userA.id, title: "a-three-renamed" })
    .select().single();
  await check(t, "upsert merges on pk conflict",
    (upsert.data as any)?.title === "a-three-renamed" && (upsert.data as any)?.id === insertedId,
    JSON.stringify(upsert));

  // --- delete -------------------------------------------------------------
  const delOther = await userB.client.from("e2e_todos").delete().eq("title", "a-two").select();
  await check(t, "delete of another user's row affects nothing",
    !delOther.error && delOther.data?.length === 0, JSON.stringify(delOther));

  const delOwn = await userA.client.from("e2e_todos").delete().eq("id", insertedId).select();
  await check(t, "delete own row", delOwn.data?.length === 1, JSON.stringify(delOwn));

  // --- error shapes / hidden surface --------------------------------------
  const hidden = await svc.from("user").select();
  await check(t, "internal auth table is hidden (PGRST205)", hidden.error?.code === "PGRST205",
    JSON.stringify(hidden));

  const missing = await svc.from("no_such_table").select();
  await check(t, "unknown table is PGRST205", missing.error?.code === "PGRST205",
    JSON.stringify(missing));

  const badColumn = await userA.client.from("e2e_todos").select().eq("nope", 1);
  await check(t, "unknown column is 42703", badColumn.error?.code === "42703",
    JSON.stringify(badColumn));

  const rpc = await svc.rpc("no_such_fn");
  await check(t, "rpc answers PGRST202", rpc.error?.code === "PGRST202", JSON.stringify(rpc));

  const noKey = await fetch(`${process.env.FLARES_URL ?? "http://localhost:8787"}/rest/v1/e2e_todos`);
  await check(t, "request without any key is 401", noKey.status === 401, String(noKey.status));
});
