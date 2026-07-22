/**
 * Refresh-token rotation: rotation on refresh, replay detection, family
 * revocation on reuse, plus updateUser metadata and signOut killing the
 * session's refresh token.
 */
import { test } from "node:test";
import { client, check } from "../helpers.ts";

test("refresh-rotation", async (t) => {
  const supabase = client();
  const email = `rotate-${crypto.randomUUID()}@example.com`;
  const password = "rotation-test-password";

  const signUp = await supabase.auth.signUp({ email, password });
  const firstSession = signUp.data.session!;
  const signIn = await supabase.auth.signInWithPassword({ email, password });
  const session = signIn.data.session!;

  // --- refresh rotation --------------------------------------------------
  const refreshed = await supabase.auth.refreshSession({ refresh_token: session.refresh_token });
  await check(t, "refreshSession succeeds", !refreshed.error, refreshed.error?.message);
  await check(t, "refresh returns a rotated refresh token",
    refreshed.data?.session?.refresh_token && refreshed.data.session.refresh_token !== session.refresh_token);

  const replay = await supabase.auth.refreshSession({ refresh_token: session.refresh_token });
  await check(t, "replaying a used refresh token is rejected", Boolean(replay.error), JSON.stringify(replay.data));

  const afterReplay = await supabase.auth.refreshSession({
    refresh_token: refreshed.data.session!.refresh_token,
  });
  await check(t, "token reuse kills the whole rotation family", Boolean(afterReplay.error),
    JSON.stringify(afterReplay.data));

  // --- update user -------------------------------------------------------
  const stillValid = await supabase.auth.refreshSession({ refresh_token: firstSession.refresh_token });
  await check(t, "an unrelated session survives the revocation", !stillValid.error, stillValid.error?.message);

  const live = stillValid.data.session!;
  const liveClient = client();
  await liveClient.auth.setSession({
    access_token: live.access_token,
    refresh_token: live.refresh_token,
  });
  const updated = await liveClient.auth.updateUser({ data: { display_name: "Grace" } });
  await check(t, "updateUser merges user_metadata",
    updated.data?.user?.user_metadata?.display_name === "Grace",
    updated.error?.message ?? JSON.stringify(updated.data?.user?.user_metadata));

  // --- sign out ----------------------------------------------------------
  const signedOut = await liveClient.auth.signOut();
  await check(t, "signOut succeeds", !signedOut.error, signedOut.error?.message);

  const afterSignOut = await supabase.auth.refreshSession({ refresh_token: live.refresh_token });
  await check(t, "refresh token is dead after signOut", Boolean(afterSignOut.error),
    JSON.stringify(afterSignOut.data));
});
