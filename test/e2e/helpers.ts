/**
 * Shared harness for the e2e suites in test/e2e/auth/. Everything goes through
 * the public wire (supabase-js or plain fetch) — nothing here may reach into
 * the server's internals.
 */
import { createClient, type SupabaseClient } from "@supabase/supabase-js";
import { readFileSync } from "node:fs";
import { createHmac } from "node:crypto";
import type { TestContext } from "node:test";
import assert from "node:assert/strict";

export const BASE_URL = process.env.FLARES_URL ?? "http://localhost:8787";
export const ANON = process.env.FLARES_ANON_KEY ?? "local-anon-key";
export const SERVICE = process.env.FLARES_SERVICE_ROLE_KEY ?? "local-service-role-key";

/** The dev server log the console mail/SMS backends print into. */
export const LOG = process.env.FLARES_LOG ?? "/tmp/wd.log";

/**
 * Email sends are rate limited per client IP. Without a distinct address per
 * run the suite would poison itself: one run's sends would exhaust the next
 * run's budget. `wrangler dev` sets no cf-connecting-ip, so the header is
 * supplied here and every request in a run shares one synthetic address.
 */
const RUN_IP = `10.${Math.floor(Math.random() * 256)}.${Math.floor(Math.random() * 256)}.${Math.floor(Math.random() * 256)}`;
export const RUN_HEADERS = { "cf-connecting-ip": RUN_IP };
/** The flood test deliberately exhausts a bucket, so it gets its own address. */
export const FLOOD_HEADERS = { "cf-connecting-ip": `10.255.${Math.floor(Math.random() * 256)}.${Math.floor(Math.random() * 256)}` };

export function client(extraHeaders: Record<string, string> = {}): SupabaseClient {
  return createClient(BASE_URL, ANON, {
    auth: { persistSession: false, autoRefreshToken: false, detectSessionInUrl: false },
    global: { headers: { ...RUN_HEADERS, ...extraHeaders } },
  });
}

/** Client holding the service-role key — bypasses RLS on /rest/v1. */
export function serviceClient(): SupabaseClient {
  return createClient(BASE_URL, SERVICE, {
    auth: { persistSession: false, autoRefreshToken: false, detectSessionInUrl: false },
    global: { headers: { ...RUN_HEADERS } },
  });
}

/**
 * One check = one node:test subtest. A failing check marks the suite failed
 * but the flow keeps going, so later checks still report.
 */
export function check(t: TestContext, name: string, ok: unknown, detail?: string): Promise<void> {
  return t.test(name, () => {
    if (detail === undefined) assert.ok(ok);
    else assert.ok(ok, detail);
  });
}

export function sleep(ms: number): Promise<void> {
  return new Promise((r) => setTimeout(r, ms));
}

export function readLog(): string {
  try {
    return readFileSync(LOG, "utf8");
  } catch {
    return "";
  }
}

/** The last console-mailer block addressed to `address`, or null. */
export function latestMailBlockFor(address: string): string | null {
  const blocks = readLog()
    .split("[mailer:console]")
    .filter((b) => b.includes(`to=${address}`));
  return blocks.at(-1) ?? null;
}

/** The six-digit code from the most recent email to `address`, or null. */
export function latestCodeFor(address: string): string | null {
  return latestMailBlockFor(address)?.match(/\b(\d{6})\b/)?.[1] ?? null;
}

/** The six-digit code from the most recent SMS to `number`, or null. */
export function latestSmsFor(number: string): string | null {
  const blocks = readLog()
    .split("[sms:console]")
    .filter((b) => b.includes(`to=${number}`));
  return blocks.at(-1)?.match(/\b(\d{6})\b/)?.[1] ?? null;
}

/** Decoded JWT payload; `any` because assertions poke at arbitrary fields. */
export function claimsOf(token: string): any {
  return JSON.parse(atob(token.split(".")[1]!.replace(/-/g, "+").replace(/_/g, "/")));
}

export function headerOf(token: string): any {
  return JSON.parse(atob(token.split(".")[0]!.replace(/-/g, "+").replace(/_/g, "/")));
}

/**
 * Independent TOTP implementation, so a bug that affected both the server's
 * sign and verify would not cancel itself out.
 */
export function totpNow(secretBase32: string, at = Date.now()): string {
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  let bits = 0;
  let value = 0;
  const bytes: number[] = [];
  for (const char of secretBase32.toUpperCase().replace(/=+$/, "")) {
    value = (value << 5) | alphabet.indexOf(char);
    bits += 5;
    if (bits >= 8) {
      bytes.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }

  const counter = Math.floor(at / 1000 / 30);
  const buf = Buffer.alloc(8);
  buf.writeUInt32BE(Math.floor(counter / 2 ** 32), 0);
  buf.writeUInt32BE(counter >>> 0, 4);

  const mac = createHmac("sha1", Buffer.from(bytes)).update(buf).digest();
  const offset = mac[mac.length - 1]! & 0x0f;
  const binary =
    ((mac[offset]! & 0x7f) << 24) |
    ((mac[offset + 1]! & 0xff) << 16) |
    ((mac[offset + 2]! & 0xff) << 8) |
    (mac[offset + 3]! & 0xff);
  return String(binary % 1_000_000).padStart(6, "0");
}
